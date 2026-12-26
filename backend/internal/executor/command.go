// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michielvha/stackweaver/backend/internal/launcher/jobproc"
)

// orphanPipeWait is how long a stopped command waits for its output pipes to close.
var orphanPipeWait = 10 * time.Second

// Run runs cmd like cmd.Run, with one difference once ctx is done: it waits at most orphanPipeWait
// for the command's output to finish, then closes the pipes and returns. A descendant that the stop
// does not reach, such as the SSH child of git, can hold the pipes open, and an executor that never
// returns keeps its launcher from deregistering. A command that exits on its own is never cut
// short: its output is delivered whole however long its writers take, so a slow log stream cannot
// turn a successful job into a failed one. cmd must have been made with exec.CommandContext(ctx).
//
// cmd runs in a process group of its own unless the caller set its process attributes, and what is
// left in that group when the command exits is killed (#1426).
func Run(ctx context.Context, cmd *exec.Cmd) error {
	return RunStarted(ctx, cmd, nil)
}

// RunStarted is Run that calls started with the process ID once the command has started and before
// it is waited on, so a caller can bind something to exactly that process (#1384: the Git credential
// broker answers only init's descendants).
func RunStarted(ctx context.Context, cmd *exec.Cmd, started func(pid int)) error {
	_, err := run(ctx, cmd, started)
	return err
}

// RunStopped is Run that also reports whether the end of ctx is what ended the command. The answer is
// fixed when the command exits: one that exited on its own was not stopped, also when ctx ends while
// its output is still being delivered.
func RunStopped(ctx context.Context, cmd *exec.Cmd) (stopped bool, err error) {
	return run(ctx, cmd, nil)
}

func run(ctx context.Context, cmd *exec.Cmd, started func(pid int)) (stopped bool, err error) {
	jobproc.Isolate(cmd)
	var killed atomic.Bool
	if kill := cmd.Cancel; kill != nil {
		cmd.Cancel = func() error {
			err := kill()
			killed.Store(err == nil)
			return err
		}
	}
	var pipes outputPipes
	if err := pipes.attach(cmd); err != nil {
		return false, err
	}
	if err := cmd.Start(); err != nil {
		pipes.abort()
		return false, err
	}
	if started != nil {
		started(cmd.Process.Pid)
	}
	pipes.start()
	jobproc.Settle(cmd)
	err = cmd.Wait()
	// The kill also succeeds on a command that has just exited and is not reaped yet. That one has an
	// exit code; a killed one has none.
	stopped = killed.Load() && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == -1
	if copyErr := pipes.wait(ctx); err == nil {
		err = copyErr
	}
	return stopped, err
}

// Output runs cmd like cmd.Output, with the bounded stop of Run.
func Output(ctx context.Context, cmd *exec.Cmd) ([]byte, error) {
	if cmd.Stdout != nil {
		return nil, errors.New("exec: Stdout already set")
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	captureStderr := cmd.Stderr == nil
	if captureStderr {
		cmd.Stderr = &stderr
	}
	err := Run(ctx, cmd)
	var exitErr *exec.ExitError
	if captureStderr && errors.As(err, &exitErr) {
		exitErr.Stderr = stderr.Bytes()
	}
	return stdout.Bytes(), err
}

// CombinedOutput runs cmd like cmd.CombinedOutput, with the bounded stop of Run.
func CombinedOutput(ctx context.Context, cmd *exec.Cmd) ([]byte, error) {
	return CombinedOutputStarted(ctx, cmd, nil)
}

// CombinedOutputStarted is CombinedOutput with RunStarted's started callback.
func CombinedOutputStarted(ctx context.Context, cmd *exec.Cmd, started func(pid int)) ([]byte, error) {
	if cmd.Stdout != nil || cmd.Stderr != nil {
		return nil, errors.New("exec: Stdout or Stderr already set")
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := RunStarted(ctx, cmd, started)
	return out.Bytes(), err
}

// outputPipes gives each output writer of a command that is not a file a pipe of the executor's
// own, so the executor, not exec.Cmd, decides how long to wait for it.
type outputPipes struct {
	copies  []pipeCopy
	writers []*os.File // the child's ends, closed in the parent once the child has them
	errs    []error
	wg      sync.WaitGroup
}

type pipeCopy struct {
	r *os.File
	w io.Writer
}

func (p *outputPipes) attach(cmd *exec.Cmd) error {
	shared := cmd.Stdout != nil && cmd.Stdout == cmd.Stderr
	if err := p.replace(&cmd.Stdout); err != nil {
		return err
	}
	if shared {
		cmd.Stderr = cmd.Stdout
		return nil
	}
	if err := p.replace(&cmd.Stderr); err != nil {
		p.abort()
		return err
	}
	return nil
}

// replace leaves *w as it is when it is nil or a file, which the child writes directly, and
// otherwise puts in its place the write end of a new pipe whose copy goes into the original writer.
func (p *outputPipes) replace(w *io.Writer) error {
	if *w == nil {
		return nil
	}
	if _, ok := (*w).(*os.File); ok {
		return nil
	}
	r, wf, err := os.Pipe()
	if err != nil {
		return err
	}
	p.copies = append(p.copies, pipeCopy{r: r, w: *w})
	p.writers = append(p.writers, wf)
	*w = wf
	return nil
}

func (p *outputPipes) start() {
	for _, f := range p.writers {
		_ = f.Close()
	}
	p.errs = make([]error, len(p.copies))
	for i, c := range p.copies {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			_, p.errs[i] = io.Copy(c.w, c.r)
		}()
	}
}

// wait waits for every copy to reach the end of its pipe. Only once ctx is done does it bound that
// wait by orphanPipeWait, after which it closes the pipes and reports exec.ErrWaitDelay.
func (p *outputPipes) wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		select {
		case <-done:
		case <-time.After(orphanPipeWait):
			for _, c := range p.copies {
				_ = c.r.Close()
			}
			<-done
			return exec.ErrWaitDelay
		}
	}
	for i, c := range p.copies {
		_ = c.r.Close()
		if p.errs[i] != nil {
			return p.errs[i]
		}
	}
	return nil
}

// abort closes both ends of every pipe when the command never started.
func (p *outputPipes) abort() {
	for _, f := range p.writers {
		_ = f.Close()
	}
	for _, c := range p.copies {
		_ = c.r.Close()
	}
}

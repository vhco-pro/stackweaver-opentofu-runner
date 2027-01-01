// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"sync"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/settings"
)

// newRunMask masks the sensitive values a run was given. Only text for a person passes through it: the log,
// the console, the reported output and the errors. The saved plan, its JSON and the state never do.
func newRunMask(arts *runnercontract.TofuArtifacts) *outputmask.Mask {
	m := &outputmask.Mask{}
	maskSensitiveValues(m, arts.SensitiveValues)
	if arts.Registry != nil {
		for _, h := range arts.Registry.Hosts {
			m.Add(h.Token)
		}
	}
	for _, credential := range settings.MirrorURLCredentials(arts.Mirror) {
		m.Add(credential.Value)
	}
	for name, value := range arts.EnvironmentVars {
		maskEnvironment(m, []string{name + "=" + value})
	}
	return m
}

func maskSensitiveValues(m *outputmask.Mask, values []string) {
	m.Add(values...)
	for _, value := range values {
		// OpenTofu prints a JSON document as an object, each of its texts on a line of its own.
		if text := strings.TrimSpace(value); strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
			dec := json.NewDecoder(strings.NewReader(text))
			dec.UseNumber()
			var document any
			if dec.Decode(&document) == nil {
				m.Add(outputmask.LeafTexts(document)...)
			}
		}
	}
}

// maskEnvironment masks what the engine's environment holds under a secret's name, which includes what the
// executor obtained itself, such as a Vault token.
func maskEnvironment(m *outputmask.Mask, env []string) {
	m.AddEnv(env)
	for _, entry := range env {
		if name, value, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "TF_TOKEN_") {
			m.Add(value)
		}
	}
}

// maskedCredentials masks each Git credential from the moment it is answered.
type maskedCredentials struct {
	gitCredentialWindow
	mask *outputmask.Mask
}

func (c maskedCredentials) GitCredential(ctx context.Context, req runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool, error) {
	answer, ok, err := c.gitCredentialWindow.GitCredential(ctx, req)
	c.mask.AddSecrets(answer.Password, answer.PrivateKey)
	if answer.Password != "" {
		// Git sends the two as an HTTP Basic credential.
		c.mask.AddSecrets(base64.StdEncoding.EncodeToString([]byte(answer.Username + ":" + answer.Password)))
	}
	return answer, ok, err
}

// engineOutput takes what the engine writes to stdout and stderr and passes it on by whole lines, masked. Two
// goroutines copy the two pipes (AUD-028), a pipe hands a line over in any pieces, and a value must be
// seen whole to be masked, so each stream has its own splitter and one mutex guards what they share.
type engineOutput struct {
	stdout, stderr io.Writer
	flush          func() // passes on a last line without a newline, once the engine has ended
}

func newEngineOutput(mask *outputmask.Mask, streamer *streamWriter, fullOutput, stdout, stderr io.Writer) engineOutput {
	var mu sync.Mutex
	stream := func(console io.Writer) *lockedLines {
		var rests []string
		return &lockedLines{mu: &mu, lines: executor.LineSplitter{Line: func(line string) {
			var masked string
			masked, rests = mask.WrappedLine(line, rests)
			streamer.writeMasked(line, masked)
			_, _ = io.WriteString(fullOutput, masked)
			_, _ = io.WriteString(console, masked)
		}}}
	}
	out, errOut := stream(stdout), stream(stderr)
	return engineOutput{stdout: out, stderr: errOut, flush: func() {
		mu.Lock()
		defer mu.Unlock()
		out.lines.Flush()
		errOut.lines.Flush()
	}}
}

// lockedLines is a LineSplitter that shares its mutex.
type lockedLines struct {
	mu    *sync.Mutex
	lines executor.LineSplitter
}

func (l *lockedLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lines.Write(p)
}

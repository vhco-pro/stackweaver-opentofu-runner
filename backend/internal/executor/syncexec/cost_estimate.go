// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/michielvha/stackweaver/core/costestimate"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"golang.org/x/net/http/httpproxy"
)

const (
	// costEstimateTimeout is the time the step has in all (cost-estimates.md, D2).
	costEstimateTimeout = 5 * time.Minute
	// infracostPath is where the OpenTofu job image keeps the program.
	infracostPath = "/usr/local/libexec/stackweaver/infracost"
)

// costEstimateEnvironment is everything the pricing program can read from its environment: a path to find nothing
// else with, a home and a temporary directory in the work directory, and the program's own settings. It gets none
// of the executor's environment, no mirror setting and no cloud identity (AC-03). It reaches the relay on the
// loopback address and nothing else, so it needs no proxy.
func costEstimateEnvironment(dir, relayURL, key string) []string {
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir}
	return append(env, costestimate.Command("", relayURL, key).Env...)
}

// findInfracost returns the pricing program, or an error that names what is missing.
func findInfracost(configured string) (string, error) {
	candidates := []string{configured, infracostPath}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() { //nolint:gosec // G703: the program path is the operator's setting or the image's fixed one
			return c, nil
		}
	}
	if configured == "" {
		if p, err := exec.LookPath("infracost"); err == nil {
			return p, nil
		}
	}
	return "", errors.New("this launcher cannot estimate costs: infracost is not at " + infracostPath +
		" and not on the path; use the OpenTofu job image or install infracost")
}

// relayClient returns the client with which the relay asks the price server: through the proxy of the deployment's
// mirror settings, if it has one, and with its CA certificates. The relay holds the proxy, so that the pricing program does not need it.
func relayClient(own []string) (*http.Client, error) {
	m := map[string]string{}
	for _, kv := range own {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	pick := func(names ...string) string {
		for _, n := range names {
			if v := os.Getenv(n); v != "" {
				return v
			}
			if v := m[n]; v != "" {
				return v
			}
		}
		return ""
	}
	cfg := httpproxy.Config{
		HTTPProxy:  pick("HTTP_PROXY", "http_proxy"),
		HTTPSProxy: pick("HTTPS_PROXY", "https_proxy"),
		NoProxy:    pick("NO_PROXY", "no_proxy"),
	}
	proxy := cfg.ProxyFunc()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = func(r *http.Request) (*url.URL, error) { return proxy(r.URL) }
	if bundle := m["SSL_CERT_FILE"]; bundle != "" {
		pem, err := os.ReadFile(bundle) //nolint:gosec // the executor wrote this bundle from the mirror settings
		if err != nil {
			return nil, fmt.Errorf("reading the CA bundle of the mirror settings: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(pem)
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: relayUpstreamLimit}, nil
}

// limitedBuffer keeps what the program writes up to costestimate.MaxOutput and notes that there was more.
type limitedBuffer struct {
	bytes.Buffer
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	room := costestimate.MaxOutput + 1 - b.Len()
	if room <= 0 {
		b.over = true
		return len(p), nil
	}
	if len(p) > room {
		b.over = true
		p = p[:room]
	}
	_, _ = b.Buffer.Write(p)
	return len(p), nil
}

// runCostEstimate prices the plan of a cost estimate item: it writes the reduced plan to an empty directory, starts
// the relay and the pricing program with a fixed environment, and reads the program's report into our own
// types. The estimate ends as an error, with its reason, when the program is missing, the price server fails, the
// program fails or the time is up; it never ends in amounts that are partly wrong.
func runCostEstimate(ctx context.Context, arts *runnercontract.WorkItemArtifacts, workDir, program string, timeout time.Duration, own []string, out io.Writer, result *runnercontract.WorkResult) error {
	in := arts.CostEstimate
	if in == nil || len(in.Plan) == 0 || in.PricesURL == "" {
		return errors.New("the cost estimate has no plan or no price server")
	}
	bin, err := findInfracost(program)
	if err != nil {
		return err
	}
	dir := filepath.Join(workDir, "estimate")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("creating the estimate directory: %w", err)
	}
	planFile := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planFile, in.Plan, 0o600); err != nil {
		return fmt.Errorf("writing the plan: %w", err)
	}

	client, err := relayClient(own)
	if err != nil {
		return err
	}
	relay := NewCostRelay(in.PricesURL, in.PricesToken, client)
	addr, stop, err := relay.Serve(ctx)
	if err != nil {
		return err
	}
	defer stop()

	if timeout <= 0 {
		timeout = costEstimateTimeout
	}
	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	inv := costestimate.Command(planFile, "http://"+addr, relay.Key())
	cmd := exec.CommandContext(stepCtx, bin, inv.Args...) //nolint:gosec // the pricing program of the job image, with arguments of our own
	cmd.Dir = dir
	cmd.Env = costEstimateEnvironment(dir, "http://"+addr, relay.Key())
	var stdout limitedBuffer
	var stderr limitedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	_, _ = fmt.Fprintln(out, "Pricing the plan")
	runErr := cmd.Run()

	if stderr.Len() > 0 {
		result.Stderr = tail(stderr.String(), 4096)
	}
	// The price server decides first: the program shows a question that failed as a resource without a price.
	if err := relay.Err(); err != nil {
		return fmt.Errorf("the price server does not answer: %w", err)
	}
	if stepCtx.Err() != nil && ctx.Err() == nil {
		return fmt.Errorf("the estimate took longer than %s", timeout)
	}
	if runErr != nil {
		return fmt.Errorf("the pricing program failed: %w", runErr)
	}
	if stdout.over {
		return costestimate.ErrOutputTooLarge
	}
	est, err := costestimate.Read(&stdout.Buffer)
	if err != nil {
		return fmt.Errorf("reading the price report: %w", err)
	}
	result.CostEstimate = &runnercontract.CostEstimateOutcome{Estimate: est}
	return nil
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

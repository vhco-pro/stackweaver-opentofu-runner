// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/michielvha/stackweaver/core/costestimate"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The pricing program is faked by this test binary: a script runs it again with the mode of the test in its
// arguments, because the program's own arguments and environment are fixed and must stay so.
const fakeMode = "-fake-infracost-mode"

// init runs before the package's TestMain, so that the fake program never starts the tests.
func init() {
	if i := slices.Index(os.Args, fakeMode); i >= 0 {
		os.Exit(fakeInfracost(os.Args[i+1], os.Args[i+2:]))
	}
}

// fakeInfracost behaves like the program in the mode named: "ok" asks the relay for 25 prices and prints the stored
// report, after recording what it could read in the file named by args[0]; the others fail in one way each.
func fakeInfracost(mode string, args []string) int {
	switch mode {
	case "ok":
		record, report := args[0], args[1]
		cwd, _ := os.Getwd()
		entries, _ := os.ReadDir(cwd)
		var names []string
		for _, e := range entries {
			// Rosetta, which runs an amd64 test binary on an arm64 host, keeps its cache in the home directory.
			if only, _ := os.ReadDir(e.Name()); e.Name() == ".cache" && len(only) == 1 && only[0].Name() == "rosetta" {
				continue
			}
			names = append(names, e.Name())
		}
		rec := map[string]any{"env": os.Environ(), "cwd": cwd, "files": names, "args": os.Args}
		b, _ := json.Marshal(rec)
		_ = os.WriteFile(record, b, 0o600) //nolint:gosec // the record file of this test
		var qs []map[string]any
		for i := range 25 {
			qs = append(qs, map[string]any{"query": fmt.Sprintf("q%02d", i), "variables": nil})
		}
		body, _ := json.Marshal(qs)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, os.Getenv("INFRACOST_PRICING_API_ENDPOINT")+"/graphql", bytes.NewReader(body)) //nolint:gosec // a stand-in program
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Api-Key", os.Getenv("INFRACOST_API_KEY"))
		res, err := http.DefaultClient.Do(req) //nolint:gosec // a stand-in program
		if err != nil || res.StatusCode != http.StatusOK {
			// Like the program: a failed question is a resource without a price, not an error.
			fmt.Fprintln(os.Stderr, "no prices")
		}
		if res != nil {
			_ = res.Body.Close()
		}
		data, _ := os.ReadFile(report) //nolint:gosec // the stored report of this test
		_, _ = os.Stdout.Write(data)
		return 0
	case "hang":
		time.Sleep(time.Minute)
		return 0
	case "nonsense":
		fmt.Print("this is not json")
		return 0
	case "fail":
		fmt.Fprintln(os.Stderr, "boom from the program")
		return 3
	case "huge":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte(" "), costestimate.MaxOutput+10))
		return 0
	}
	return 99
}

// program writes a script that starts this test binary as the fake program.
func program(t *testing.T, mode string, args ...string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "infracost")
	script := fmt.Sprintf("#!/bin/sh\nexec %q %s %s %s \"$@\"\n", exe, fakeMode, mode, strings.Join(quoteAll(args), " "))
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { //nolint:gosec // a script of this test
		t.Fatal(err)
	}
	return path
}

func quoteAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}

func newPlanItem(t *testing.T, pricesURL, token string) *runnercontract.WorkItemArtifacts {
	t.Helper()
	return &runnercontract.WorkItemArtifacts{
		Kind: runnercontract.WorkItemKindCostEstimate,
		CostEstimate: &runnercontract.CostEstimateInput{
			Plan: json.RawMessage(`{"format_version":"1.2","resource_changes":[],"planned_values":{}}`), PricesURL: pricesURL, PricesToken: token,
		},
	}
}

func storedReport(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("../../../../core/costestimate/testdata/create.infracost.json")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestCostEstimateRunsTheProgramWithAFixedEnvironment(t *testing.T) {
	// Secrets of the executor's own environment, which the program must not see.
	t.Setenv("STACKWEAVER_JOB_TOKEN", "job-token-secret")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
	t.Setenv("HTTPS_PROXY", "http://user:proxy-password@proxy.invalid:3128")
	ps := &priceServer{t: t}
	up := httptest.NewServer(ps)
	defer up.Close()
	record := filepath.Join(t.TempDir(), "record.json")

	var result runnercontract.WorkResult
	var log bytes.Buffer
	work := t.TempDir()
	err := runCostEstimate(context.Background(), newPlanItem(t, up.URL, "price-token"), work, program(t, "ok", record, storedReport(t)), 0, nil, &log, &result)
	if err != nil {
		t.Fatalf("runCostEstimate: %v", err)
	}
	if result.CostEstimate == nil || result.CostEstimate.Estimate.Proposed.String() != "225.098" || result.CostEstimate.Estimate.Matched != 7 {
		t.Fatalf("the estimate was not read: %+v", result.CostEstimate)
	}
	if ps.requests != 3 { // 25 questions, ten at a time
		t.Errorf("the price server saw %d requests, want 3", ps.requests)
	}

	var rec struct {
		Env   []string `json:"env"`
		Cwd   string   `json:"cwd"`
		Files []string `json:"files"`
		Args  []string `json:"args"`
	}
	raw, err := os.ReadFile(record) //nolint:gosec // the record of this test
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, kv := range rec.Env {
		k, _, _ := strings.Cut(kv, "=")
		names = append(names, k)
		for _, secret := range []string{"job-token-secret", "aws-secret", "proxy-password", "price-token"} {
			if strings.Contains(kv, secret) {
				t.Errorf("the program can read %q in %s", secret, k)
			}
		}
	}
	for _, kv := range rec.Env {
		if key, ok := strings.CutPrefix(kv, "INFRACOST_API_KEY="); ok && (len(key) < 32 || key == "placeholder") {
			t.Errorf("the program's key %q is not a secret of this run", key)
		}
	}
	sort.Strings(names)
	want := []string{"CHECKPOINT_DISABLE", "HOME", "INFRACOST_API_KEY", "INFRACOST_CURRENCY", "INFRACOST_ENABLE_CLOUD", "INFRACOST_NO_COLOR", "INFRACOST_PRICING_API_ENDPOINT", "INFRACOST_SKIP_UPDATE_CHECK", "PATH", "TMPDIR"}
	// The shell that starts the fake may add PWD, SHLVL and "_"; nothing else is allowed.
	var extra []string
	for _, n := range names {
		if !slices.Contains(want, n) && n != "PWD" && n != "SHLVL" && n != "_" && n != "OLDPWD" {
			extra = append(extra, n)
		}
	}
	if len(extra) > 0 {
		t.Errorf("the program has environment variables it must not have: %v", extra)
	}
	for _, n := range want {
		if !slices.Contains(names, n) {
			t.Errorf("the program lacks %s", n)
		}
	}
	if !slices.Equal(rec.Files, []string{"plan.json"}) {
		t.Errorf("the directory of the program holds %v, want only plan.json", rec.Files)
	}
	if !strings.HasPrefix(rec.Cwd, work) {
		t.Errorf("the program runs in %s, outside the work directory", rec.Cwd)
	}
	if !strings.Contains(strings.Join(rec.Args, " "), "breakdown --path") {
		t.Errorf("arguments = %v", rec.Args)
	}
	if strings.Contains(log.String(), "price-token") {
		t.Error("the token is in the log")
	}
	if got := ps.headers[0].Get("Authorization"); got != "Bearer price-token" {
		t.Errorf("the price server got %q, want the token from the executor", got)
	}
}

func TestCostEstimateFailsWhenTheProgramIsMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var result runnercontract.WorkResult
	err := runCostEstimate(context.Background(), newPlanItem(t, "http://127.0.0.1:1", ""), t.TempDir(), filepath.Join(t.TempDir(), "nope"), 0, nil, io.Discard, &result)
	if err == nil || !strings.Contains(err.Error(), "infracost is not at") {
		t.Fatalf("err = %v, want a message that names the missing program", err)
	}
	if result.CostEstimate != nil {
		t.Error("an estimate came out of a missing program")
	}
}

func TestCostEstimateFailsWhenThePriceServerRefuses(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusInternalServerError) }))
	defer up.Close()
	var result runnercontract.WorkResult
	// The program prints a report, as it does, with the failed question shown as a resource without a price.
	err := runCostEstimate(context.Background(), newPlanItem(t, up.URL, ""), t.TempDir(), program(t, "ok", filepath.Join(t.TempDir(), "r"), storedReport(t)), 0, nil, io.Discard, &result)
	if err == nil || !strings.Contains(err.Error(), "price server does not answer") {
		t.Fatalf("err = %v, want the price server named", err)
	}
	if result.CostEstimate != nil {
		t.Error("amounts came out of a price server that failed")
	}
}

func TestCostEstimateFailsWhenThePriceServerIsUnreachable(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	url := up.URL
	up.Close()
	var result runnercontract.WorkResult
	err := runCostEstimate(context.Background(), newPlanItem(t, url, ""), t.TempDir(), program(t, "ok", filepath.Join(t.TempDir(), "r"), storedReport(t)), 0, nil, io.Discard, &result)
	if err == nil || !strings.Contains(err.Error(), "price server does not answer") {
		t.Fatalf("err = %v", err)
	}
}

func TestCostEstimateFailsWhenTheProgramHangs(t *testing.T) {
	var result runnercontract.WorkResult
	start := time.Now()
	err := runCostEstimate(context.Background(), newPlanItem(t, "http://127.0.0.1:1", ""), t.TempDir(), program(t, "hang"), 300*time.Millisecond, nil, io.Discard, &result)
	if err == nil || !strings.Contains(err.Error(), "took longer than") {
		t.Fatalf("err = %v, want the time limit named", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("the step took %s to give up on a hanging program", time.Since(start))
	}
}

func TestCostEstimateFailsOnAnswersThatAreNonsense(t *testing.T) {
	for mode, want := range map[string]string{"nonsense": "reading the price report", "fail": "pricing program failed", "huge": "larger than 4 MB"} {
		t.Run(mode, func(t *testing.T) {
			var result runnercontract.WorkResult
			err := runCostEstimate(context.Background(), newPlanItem(t, "http://127.0.0.1:1", ""), t.TempDir(), program(t, mode), 0, nil, io.Discard, &result)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want %q", err, want)
			}
			if mode == "fail" && !strings.Contains(result.Stderr, "boom from the program") {
				t.Errorf("the program's diagnostics are lost: %q", result.Stderr)
			}
		})
	}
}

func TestCostEstimateNeedsItsInput(t *testing.T) {
	for _, in := range []*runnercontract.CostEstimateInput{nil, {}, {Plan: json.RawMessage(`{}`)}} {
		arts := &runnercontract.WorkItemArtifacts{CostEstimate: in}
		err := runCostEstimate(context.Background(), arts, t.TempDir(), program(t, "ok"), 0, nil, io.Discard, &runnercontract.WorkResult{})
		if err == nil || errors.Is(err, costestimate.ErrOutputTooLarge) {
			t.Errorf("input %+v: err = %v", in, err)
		}
	}
}

func TestCostEstimateAsksThePriceServerThroughTheMirrorProxy(t *testing.T) {
	var viaProxy int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viaProxy++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"data":{"products":[]}}]`))
	}))
	defer proxy.Close()
	client, err := relayClient([]string{"HTTP_PROXY=" + proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	relay := NewCostRelay("http://prices.invalid", "", client)
	front := frontOf(t, relay)
	defer front.Close()
	if status, _ := ask(t, front.URL, questions(1)); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if viaProxy != 1 {
		t.Errorf("%d requests through the proxy, want 1", viaProxy)
	}
}

func TestCostEstimateMasksThePriceServersTokenAndItsAddressCredentials(t *testing.T) {
	arts := &runnercontract.WorkItemArtifacts{CostEstimate: &runnercontract.CostEstimateInput{
		PricesToken: "none", PricesURL: "https://user:" + "urlsecret@prices.internal.example",
	}}
	m := newSyncMask(arts)
	for _, secret := range []string{"none", "urlsecret"} {
		if got := m.Lines("the server said " + secret); strings.Contains(got, secret) {
			t.Errorf("%q is in the log: %q", secret, got)
		}
	}
}

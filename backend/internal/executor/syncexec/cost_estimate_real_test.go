// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// TestCostEstimateWithTheRealProgramSendsNothingButPriceQuestions is run by scripts/cost-accuracy/no-leak.sh, which
// gives it the real pricing program, a plan whose names, tags, keys, variables and account number are unique words,
// and a network namespace with only the loopback address. It proves that the price server gets price questions, and no word of the plan.
func TestCostEstimateWithTheRealProgramSendsNothingButPriceQuestions(t *testing.T) {
	program, planFile, words := os.Getenv("COST_REAL_INFRACOST"), os.Getenv("COST_REAL_PLAN"), os.Getenv("COST_REAL_WORDS")
	if program == "" || planFile == "" || words == "" {
		t.Skip("run by scripts/cost-accuracy/no-leak.sh")
	}
	plan, err := os.ReadFile(planFile) //nolint:gosec // the plan of this proof
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range strings.Split(words, ",") {
		if !bytes.Contains(plan, []byte(w)) {
			t.Fatalf("the plan does not hold %q, so the proof would prove nothing", w)
		}
	}

	var mu sync.Mutex
	var recorded []string
	var paths []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		recorded = append(recorded, r.Method+" "+r.URL.String()+"\n"+headerText(r.Header)+"\n"+string(body))
		mu.Unlock()
		var qs []json.RawMessage
		_ = json.Unmarshal(body, &qs)
		answers := make([]string, len(qs))
		for i := range answers {
			answers[i] = `{"data":{"products":[]}}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[" + strings.Join(answers, ",") + "]"))
	}))
	defer up.Close()

	arts := &runnercontract.WorkItemArtifacts{Kind: runnercontract.WorkItemKindCostEstimate, CostEstimate: &runnercontract.CostEstimateInput{
		Plan: plan, PricesURL: up.URL, PricesToken: "tok-leak-check",
	}}
	var result runnercontract.WorkResult
	if err := runCostEstimate(context.Background(), arts, t.TempDir(), program, 0, nil, io.Discard, &result); err != nil {
		t.Fatalf("runCostEstimate: %v", err)
	}
	if result.CostEstimate == nil {
		t.Fatal("no estimate")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(recorded) == 0 {
		t.Fatal("the price server received no question: the program priced nothing")
	}
	for _, p := range paths {
		if p != "POST /graphql" {
			t.Errorf("the price server received %q, want price questions only", p)
		}
	}
	all := strings.Join(recorded, "\n---\n")
	for _, w := range strings.Split(words, ",") {
		if strings.Contains(all, w) {
			t.Errorf("the price server received %q", w)
		}
	}
	t.Logf("the price server received %d requests, %d bytes, and none of the %d words", len(recorded), len(all), len(strings.Split(words, ",")))
}

func headerText(h http.Header) string {
	var b strings.Builder
	for k, v := range h {
		b.WriteString(k + ": " + strings.Join(v, ",") + "\n")
	}
	return b.String()
}

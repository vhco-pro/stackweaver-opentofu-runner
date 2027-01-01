// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

const (
	hiddenPassword = `hidden-"pass"-${1}` //nolint:gosec // G101: test values
	hiddenPhrase   = "a hidden phrase of several words"
	hiddenKey      = "-----BEGIN KEY-----\nhidden-key-line-one\nhidden-key-line-two\n-----END KEY-----\n"
	hiddenObject   = `{"user":"app","pass":"hidden-in-object"}`
)

// sensitiveHarness has a run with four sensitive inputs, or the same run that names none of them.
func sensitiveHarness(t *testing.T, name bool) *tofuHarness {
	t.Helper()
	h := newTofuHarness(t, "run-hidden")
	h.api.artifacts.Variables = map[string]string{
		"password": hiddenPassword, "phrase": hiddenPhrase, "key": hiddenKey, "object": hiddenObject, "region": "eu-west-1",
	}
	if name {
		h.api.artifacts.SensitiveValues = []string{hiddenPassword, hiddenPhrase, hiddenKey, hiddenObject}
	}
	return h
}

func (h *tofuHarness) stub(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.record, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// reported is everything a phase sent that a person can read.
func (h *tofuHarness) reported(t *testing.T) string {
	t.Helper()
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	if h.api.completed == nil {
		t.Fatal("the phase reported no completion")
	}
	var all strings.Builder
	for _, output := range h.api.outputs {
		all.WriteString(output.Output)
		if output.PhaseState != nil {
			for _, resource := range output.PhaseState.Resources {
				all.WriteString(resource.Address + "\n" + resource.Details + "\n" + resource.ErrorMessage + "\n" + resource.ResourceID + "\n")
			}
		}
	}
	return all.String() + h.api.completed.Output + h.api.completed.ErrorMessage
}

func requireHidden(t *testing.T, text string) {
	t.Helper()
	for _, part := range []string{"hidden", "phrase of", "several words"} {
		if i := strings.Index(text, part); i >= 0 {
			t.Errorf("%q is in the output: ...%s", part, text[max(0, i-60):min(len(text), i+60)])
		}
	}
}

// printedValues is how OpenTofu prints the sensitive inputs: plain, in quotes, as an object, a key of
// several lines, and a sentence wrapped in an error.
var printedValues = "plain " + hiddenPassword + "\n" +
	"  + quoted = " + strconv.Quote(hiddenPassword) + "\n" +
	"  + literal = " + strings.ReplaceAll(strconv.Quote(hiddenPassword), "${", "$${") + "\n" +
	"  + object = jsonencode({\n      + pass = \"hidden-in-object\"\n    })\n" +
	"  + key = <<-EOT\n        " + strings.ReplaceAll(hiddenKey, "\n", "\n        ") + "EOT\n" +
	"the value a hidden phrase\nof several words is wrong\n" +
	"region eu-west-1 stays\n"

func TestRunOutputHidesSensitiveValues(t *testing.T) {
	for _, tc := range []struct {
		name, runType, command string
		fails                  bool
	}{
		{"plan", "plan", "plan", false},
		{"failed plan", "plan", "plan", true},
		{"failed init of a plan", "plan", "init", true},
		{"failed reading of the plan", "plan", "show", true},
		{"apply", "apply", "apply", false},
		{"failed apply", "apply", "apply", true},
		{"failed init of an apply", "apply", "init", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := sensitiveHarness(t, true)
			if tc.runType == "apply" {
				h.api.plan = []byte("saved-plan")
				h.api.artifacts.Plan = &runnercontract.PlanDescriptor{Path: "/api/v2/runner/jobs/run-hidden/plan"}
			}
			if tc.command != "show" {
				h.stub(t, tc.command+"-stdout", printedValues)
			}
			h.stub(t, tc.command+"-stderr", "Error: "+printedValues)
			if tc.fails {
				h.stub(t, tc.command+"-fails", "")
			}
			var console bytes.Buffer
			h.prepare(t)
			res := Execute(t.Context(), h.client, Job{ID: "run-hidden", RunType: tc.runType}, Options{Console: &console})
			if want := map[bool]string{true: "failed", false: "completed"}[tc.fails]; res.Status != want {
				t.Fatalf("status = %s, want %s: %v", res.Status, want, res.Err)
			}
			reported := h.reported(t)
			requireHidden(t, reported)
			requireHidden(t, console.String())
			if !strings.Contains(reported, "***") || !strings.Contains(reported, "region eu-west-1 stays") {
				t.Errorf("the output lost its other text or shows no mask:\n%s", reported)
			}
		})
	}
}

// The plan, its details, what an apply applies and the state are the engine's own bytes, whatever the
// output hides.
func TestMaskingLeavesPlanAndStateAlone(t *testing.T) {
	details := `{"resource_changes":[{"address":"null_resource.a","change":{"actions":["create"],"after":{"p":` + strconv.Quote(hiddenPassword) + `,"q":"hidden-in-object"}}}]}`
	if !json.Valid([]byte(details)) {
		t.Fatal("the details are no JSON")
	}
	type artifacts struct{ plan, engine, planJSON, applied, state, varfile string }
	phases := func(t *testing.T, name bool) (got artifacts) {
		h := sensitiveHarness(t, name)
		t.Setenv("STUB_RUN", hiddenPassword)
		h.stub(t, "show-stdout", details)
		if res := h.execute(t, "plan"); res.Status != "completed" {
			t.Fatalf("plan: %+v", res)
		}
		got.plan, got.engine, got.planJSON = string(h.api.plan), h.api.planEngine, h.api.completed.PlanJSON
		got.varfile = h.read(t, "varfile")
		if h.api.completed.ResourceAdditions != 1 || !h.api.completed.HasChanges {
			t.Errorf("the plan's counts are lost: %+v", h.api.completed)
		}
		h.api.artifacts.Plan = &runnercontract.PlanDescriptor{
			Path: "/api/v2/runner/jobs/run-hidden/plan", SHA256: sum(h.api.plan), SizeBytes: int64(len(h.api.plan)), InvocationSHA256: h.api.planInvocation,
		}
		h.stub(t, "state", `{"version":4,"serial":2,"outputs":{"p":{"value":`+strconv.Quote(hiddenPassword)+`}}}`)
		if res := h.execute(t, "apply"); res.Status != "completed" {
			t.Fatalf("apply: %+v", res)
		}
		got.applied, got.state = h.read(t, "applied_plan"), string(h.api.state)
		return got
	}
	masked, plain := phases(t, true), phases(t, false)
	if masked != plain {
		t.Errorf("masking changed an artifact:\n%+v\n%+v", masked, plain)
	}
	if !strings.Contains(masked.plan, hiddenPassword) || masked.applied != masked.plan || masked.planJSON != details ||
		!strings.Contains(masked.state, "hidden-") || !strings.Contains(masked.varfile, "hidden-in-object") {
		t.Errorf("an artifact misses the value it was made with: %+v", masked)
	}
}

// A sensitive value can read like the engine's own words. The counts and the resources' states are read
// before the output is masked.
func TestMaskedOutputKeepsProgress(t *testing.T) {
	h := newTofuHarness(t, "run-hidden")
	h.api.artifacts.SensitiveValues = []string{"added", "Creation", "Apply complete!", "id-of-it"}
	h.api.plan = []byte("saved-plan")
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{Path: "/api/v2/runner/jobs/run-hidden/plan"}
	h.stub(t, "apply-stdout", "null_resource.b: Creating...\nnull_resource.b: Creation complete after 0s [id=id-of-it]\n")
	if res := h.execute(t, "apply"); res.Status != "completed" {
		t.Fatalf("apply: %+v", res)
	}
	if text := h.reported(t); strings.Contains(text, "added") || strings.Contains(text, "id-of-it") {
		t.Errorf("a value is in the output:\n%s", text)
	}
	var state *runnercontract.PhaseState
	for _, output := range h.api.outputs {
		if output.PhaseState != nil {
			state = output.PhaseState
		}
	}
	if state == nil || state.Summary.Additions != 1 || len(state.Resources) != 2 {
		t.Fatalf("the apply's progress is lost: %+v", state)
	}
	for _, resource := range state.Resources {
		if resource.Status != "completed" || !strings.HasPrefix(resource.Address, "null_resource.") {
			t.Errorf("resource = %+v", resource)
		}
	}
}

// The errors of an apply name their resource in free text, where a value can stand in its place or be cut in two.
func TestResourceErrorsHideValues(t *testing.T) {
	h := newTofuHarness(t, "run-hidden")
	h.api.artifacts.SensitiveValues = []string{"hunter22-secret", "correct horse on battery", "wrapped pass\tphrase"}
	h.api.plan = []byte("saved-plan")
	h.api.artifacts.Plan = &runnercontract.PlanDescriptor{Path: "/api/v2/runner/jobs/run-hidden/plan"}
	h.stub(t, "show-stdout", `{"resource_changes":[{"address":"module.a.null_resource.x[\"hunter22-secret\"]","change":{"actions":["create"]}},{"address":"null_resource.b","change":{"actions":["create"]}}]}`)
	h.stub(t, "apply-stdout", "null_resource.b: Creating...\nhunter22-secret: Creating...\nhunter22-secret: Creation complete after 1s [id=7]\n")
	h.stub(t, "apply-stderr", "Error: login failed on hunter22-secret\n"+
		"Error: bad password correct horse on battery\n"+
		"Error: refused\n\n  with hunter22-secret, sorry\n"+
		"Error: the value correct horse on battery on null_resource.b\n"+
		"Error: the value wrapped pass\nphrase\n\n  with module.a.null_resource.x[\"hunter22-secret\"],\n")
	h.stub(t, "apply-fails", "")
	if res := h.execute(t, "apply"); res.Status != "failed" {
		t.Fatalf("apply: %+v", res)
	}
	const planned = `module.a.null_resource.x["hunter22-secret"]`
	text := strings.ReplaceAll(h.reported(t), planned, "planned")
	for _, part := range []string{"hunter22", "correct horse", "battery", "wrapped pass", "phrase"} {
		if strings.Contains(text, part) {
			t.Errorf("%q is in the output:\n%s", part, text)
		}
	}
	failed := map[string]string{}
	for _, output := range h.api.outputs {
		if output.PhaseState != nil {
			for _, resource := range output.PhaseState.Resources {
				if resource.Status == "failed" {
					failed[resource.Address] = resource.ErrorMessage
				}
			}
		}
	}
	if failed["null_resource.b"] != "the value ***" || failed[planned] != "the value ***" {
		t.Errorf("failed resources = %q", failed)
	}
}

// Without a sensitive value the output is what the engine wrote.
func TestOutputWithoutSensitiveValues(t *testing.T) {
	h := sensitiveHarness(t, false)
	h.stub(t, "plan-stdout", printedValues)
	if res := h.execute(t, "plan"); res.Status != "completed" || !strings.Contains(res.Output, printedValues) {
		t.Errorf("the output changed: %+v", res)
	}
}

// What the run's environment holds under a secret's name is hidden too, as in an Ansible job, and so are
// the registry's tokens and the passwords in a mirror's addresses.
func TestRunOutputHidesCredentials(t *testing.T) {
	h := newTofuHarness(t, "run-hidden")
	h.api.artifacts.EnvironmentVars = map[string]string{"CLOUD_TOKEN": "env-value-1", "TF_TOKEN_git_example_com": "env-value-2", "REGION": "eu-west-1"} //nolint:gosec // G101: test values
	h.api.artifacts.Registry = &runnercontract.RegistryBlock{Hosts: []runnercontract.RegistryHostToken{{Host: "registry.example.com", Token: "registry-value-3"}}}
	h.stub(t, "plan-stdout", "env-value-1 env-value-2 registry-value-3 eu-west-1\n")
	res := h.execute(t, "plan")
	if res.Status != "completed" || !strings.Contains(res.Output, "*** *** *** eu-west-1\n") {
		t.Errorf("output = %q (%v)", res.Output, res.Err)
	}
	mask := newRunMask(&runnercontract.TofuArtifacts{Mirror: &runnercontract.Mirror{HTTPSProxy: "http://me:proxy-value-4@proxy.example.com"}}) //nolint:gosec // G101: test values
	if got := mask.Text("proxy-value-4"); got != "***" {
		t.Errorf("the proxy's password = %q", got)
	}
}

// A value that the pipe hands over in pieces, with the other stream's output in between, is found whole.
func TestEngineOutputMasksSplitValues(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer srv.Close()
	mask := &outputmask.Mask{}
	mask.Add("hidden-value", "hidden words here")
	streamer := newStreamWriter(t.Context(), executor.NewClient(srv.URL, "token", "runner-1"), "run-1", "plan", nil)
	var full, console bytes.Buffer
	out := newEngineOutput(mask, streamer, &full, &console, &console)
	stdout, stderr := out.stdout, out.stderr
	for _, part := range []struct {
		to   io.Writer
		text string
	}{{stdout, "a hid"}, {stderr, "Error: hidden-v"}, {stdout, "den-va"}, {stderr, "alue\nhidden words\n"}, {stdout, "lue\nb\n"}, {stderr, "here\n"}, {stdout, "last hidden-"}, {stdout, "value"}} {
		if _, err := io.WriteString(part.to, part.text); err != nil {
			t.Fatal(err)
		}
	}
	out.flush()
	streamer.close()
	const want = "Error: ***\n***\na ***\nb\n***\nlast ***"
	if full.String() != want || console.String() != want {
		t.Errorf("output = %q, console = %q, want %q", full.String(), console.String(), want)
	}
}

type answeringWindow struct {
	answer runnercontract.GitCredentialAnswer
}

func (w answeringWindow) GitCredential(context.Context, runnercontract.GitCredentialRequest) (runnercontract.GitCredentialAnswer, bool, error) {
	return w.answer, true, nil
}
func (answeringWindow) CloseGitCredentialWindow(context.Context) error { return nil }

// A credential the run fetches while it runs is hidden from then on, also as Git sends it.
func TestGitCredentialsAreMasked(t *testing.T) {
	mask := &outputmask.Mask{}
	window := maskedCredentials{answeringWindow{runnercontract.GitCredentialAnswer{Username: "git", Password: "git-value-1", PrivateKey: hiddenKey}}, mask}
	if _, _, err := window.GitCredential(t.Context(), runnercontract.GitCredentialRequest{}); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"git-value-1", "hidden-key-line-two", "Z2l0OmdpdC12YWx1ZS0x"} {
		if got := mask.Text(text); got != "***" {
			t.Errorf("%q = %q", text, got)
		}
	}
}

func TestNewRunMaskLeavesInputsAlone(t *testing.T) {
	arts := runnercontract.TofuArtifacts{Variables: map[string]string{"a": hiddenObject}, SensitiveValues: []string{hiddenObject}}
	before := maps.Clone(arts.Variables)
	if newRunMask(&arts); !maps.Equal(before, arts.Variables) {
		t.Error("the mask changed the run's inputs")
	}
}

// The launcher's log names why a release could not be had, and a mirror's address can hold a token.
func TestReleaseErrorsInTheLauncherLogAreMasked(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var log bytes.Buffer
	logger.InitWithOptions(logger.Options{Output: &log})
	t.Cleanup(func() { logger.Init("") })
	mirror := httptest.NewServer(http.NotFoundHandler())
	mirror.Close()
	address := mirror.URL + "/mirror-token"
	mask := &outputmask.Mask{}
	mask.Add("mirror-token")
	use := newCacheUse(executor.NewClient(mirror.URL, "token", "runner-1"), "", nil, t.TempDir(), false, mask)
	if _, _, err := use.tofuBinary(t.Context(), "1.9.97", address); err == nil || !strings.Contains(err.Error(), "mirror-token") {
		t.Fatalf("the error does not name the address: %v", err)
	}
	_, got, _ := strings.Cut(log.String(), "Could not get opentofu")
	if strings.Contains(got, "mirror-token") || !strings.Contains(got, "***") {
		t.Errorf("log = %q", got)
	}
}

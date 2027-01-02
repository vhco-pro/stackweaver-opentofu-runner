// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

const tooLargeAnswer = `{"errors":[{"status":"413","code":"request_body_too_large","title":"Payload Too Large","detail":"The report is 20.0 MiB and this installation accepts 16.0 MiB."}]}`

// reportAPI answers a large report with large and keeps the small ones. Its status route answers
// unless down says otherwise.
type reportAPI struct {
	large func(request *http.Request) (*http.Response, error)
	down  func() bool
	sent  int // large reports
	// refuseFirst keeps the API from asking for the body, as when a gateway answers in its place.
	refuseFirst bool
	stored      []runnercontract.JobCompleteRequest
}

func (a *reportAPI) client() *Client {
	client := NewClient("http://control.example.test", "job-token", "runner-1")
	client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
		if a.down != nil && a.down() {
			return controlAnswer(request, http.StatusBadGateway, "no upstream"), nil
		}
		if request.Method == http.MethodGet {
			return controlAnswer(request, http.StatusOK, `{"status":"planning"}`), nil
		}
		if request.ContentLength > largeReportBytes {
			a.sent++
			if trace := httptrace.ContextClientTrace(request.Context()); trace != nil && trace.Got100Continue != nil && !a.refuseFirst {
				trace.Got100Continue()
			}
			return a.large(request)
		}
		var req runnercontract.JobCompleteRequest
		if err := json.NewDecoder(request.Body).Decode(&req); err != nil {
			return nil, err
		}
		a.stored = append(a.stored, req)
		return controlAnswer(request, http.StatusOK, `{}`), nil
	})
	return client
}

func largePlanReport() runnercontract.JobCompleteRequest {
	return runnercontract.JobCompleteRequest{
		Status: "completed", Output: "the plan's output", HasChanges: true, ResourceAdditions: 3,
		PlanJSON: strings.Repeat("x", 20<<20),
	}
}

func assertFailedPlanReport(t *testing.T, api *reportAPI, want ...string) {
	t.Helper()
	if len(api.stored) != 1 {
		t.Fatalf("stored %d small reports, want one", len(api.stored))
	}
	got := api.stored[0]
	if got.Status != "failed" || got.ExitCode == 0 || got.PlanJSON != "" || got.HasChanges || got.ResourceAdditions != 0 {
		t.Errorf("the run was not failed without its plan: %+v", got)
	}
	for _, text := range append(want, "20.0 MiB", "memory limit of the API") {
		if !strings.Contains(got.ErrorMessage, text) {
			t.Errorf("error message %q does not name %q", got.ErrorMessage, text)
		}
	}
	if got.Output != "the plan's output" {
		t.Errorf("output = %q, want it kept", got.Output)
	}
}

// A report the API refuses for its size is not sent again: the run fails and says why.
func TestDeliver_FailsARunWhosePlanIsTooLarge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &reportAPI{large: func(request *http.Request) (*http.Response, error) {
			if request.Header.Get("Expect") != "100-continue" {
				t.Error("a large report does not ask before it sends its body")
			}
			return controlAnswer(request, http.StatusRequestEntityTooLarge, tooLargeAnswer), nil
		}}
		client := api.client()
		if err := client.Deliver(t.Context(), "run-1", largePlanReport()); err != nil {
			t.Fatal(err)
		}
		if api.sent != 1 {
			t.Errorf("sent the refused report %d times", api.sent)
		}
		assertFailedPlanReport(t, api, "accepts 16.0 MiB")
		if got := client.ExitCode("completed"); got == ExitUnreported {
			t.Error("the launcher would report the job again")
		}
	})
}

// An API that goes away each time it receives the same report gets it three times and no more.
func TestDeliver_StopsRepeatingAReportTheAPIDoesNotSurvive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var back time.Time
		api := &reportAPI{}
		api.large = func(*http.Request) (*http.Response, error) {
			back = time.Now().Add(40 * time.Second)
			return nil, io.ErrUnexpectedEOF
		}
		api.down = func() bool { return time.Now().Before(back) }
		if err := api.client().Deliver(t.Context(), "run-1", largePlanReport()); err != nil {
			t.Fatal(err)
		}
		if api.sent != largeReportAttempts {
			t.Errorf("sent the report %d times, want %d", api.sent, largeReportAttempts)
		}
		assertFailedPlanReport(t, api)
	})
}

// A long outage, a busy API and one lost answer all end with the plan stored.
func TestDeliver_HoldsALargeReportThroughAnOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start, calls, stored := time.Now(), 0, 0
		api := &reportAPI{down: func() bool { return time.Since(start) < 20*time.Minute }}
		api.large = func(request *http.Request) (*http.Response, error) {
			calls++
			switch {
			case calls == 1:
				return nil, io.ErrUnexpectedEOF
			case calls < 12:
				return controlAnswer(request, http.StatusServiceUnavailable, `{"errors":[{"code":"report-busy"}]}`), nil
			}
			stored++
			return controlAnswer(request, http.StatusOK, `{}`), nil
		}
		client := api.client()
		if err := client.Deliver(t.Context(), "run-1", largePlanReport()); err != nil {
			t.Fatal(err)
		}
		if stored != 1 || len(api.stored) != 0 {
			t.Errorf("the plan was stored %d times and %d reports went without it", stored, len(api.stored))
		}
		if got := client.ExitCode("completed"); got != ExitCompleted {
			t.Errorf("exit = %d, want %d", got, ExitCompleted)
		}
	})
}

// A finished apply stays finished when only its output is too large to report.
func TestDeliver_ShortensAnOutputThatIsTooLarge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &reportAPI{large: func(request *http.Request) (*http.Response, error) {
			return controlAnswer(request, http.StatusRequestEntityTooLarge, tooLargeAnswer), nil
		}}
		report := runnercontract.JobCompleteRequest{Status: "completed", Output: strings.Repeat("line é\n", 3<<20) + "Apply complete!"}
		if err := api.client().Deliver(t.Context(), "run-1", report); err != nil {
			t.Fatal(err)
		}
		if len(api.stored) != 1 || api.stored[0].Status != "completed" {
			t.Fatalf("stored %d reports, want the completed one", len(api.stored))
		}
		if out := api.stored[0].Output; !strings.HasSuffix(out, "Apply complete!") || len(out) > 1<<20 || strings.ContainsRune(out, '\uFFFD') {
			t.Errorf("kept %d bytes of output, want its end", len(out))
		}
	})
}

// Escaping makes a log tail larger, and the API refuses a report by the size it arrives with.
func TestDeliver_ClassifiesAReportByItsEncodedSize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &reportAPI{large: func(request *http.Request) (*http.Response, error) {
			return controlAnswer(request, http.StatusRequestEntityTooLarge, tooLargeAnswer), nil
		}}
		report := runnercontract.JobCompleteRequest{Status: "completed", Output: strings.Repeat("&", 1<<20), ResourceAdditions: 2}
		client := api.client()
		if err := client.Deliver(t.Context(), "run-1", report); err != nil {
			t.Fatal(err)
		}
		if len(api.stored) != 1 || api.stored[0].Status != "completed" || api.stored[0].ResourceAdditions != 2 {
			t.Fatalf("stored %d reports, want the successful apply", len(api.stored))
		}
		if got := client.ExitCode("completed"); got != ExitCompleted {
			t.Errorf("exit = %d, want %d", got, ExitCompleted)
		}
	})
}

func largeInventoryReport() runnercontract.JobCompleteRequest {
	return runnercontract.JobCompleteRequest{Status: "completed", WorkResult: &runnercontract.WorkResult{
		Inventory: json.RawMessage(`{"_meta":"` + strings.Repeat("h", 5<<20) + `"}`),
	}}
}

// A large inventory waits for its place like a plan does, and is stored whole.
func TestDeliver_SendsALargeInventoryWithCare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		api := &reportAPI{large: func(request *http.Request) (*http.Response, error) {
			if request.Header.Get("Expect") != "100-continue" || request.Header.Get(runnercontract.PlanReportHeader) != "" {
				t.Errorf("headers = %v", request.Header)
			}
			if calls++; calls == 1 {
				return controlAnswer(request, http.StatusServiceUnavailable, `{"errors":[{"code":"report-busy"}]}`), nil
			}
			return controlAnswer(request, http.StatusOK, `{}`), nil
		}}
		if err := api.client().Deliver(t.Context(), "wi-1", largeInventoryReport()); err != nil {
			t.Fatal(err)
		}
		if calls != 2 || len(api.stored) != 0 {
			t.Errorf("sent the inventory %d times and %d reports without it", calls, len(api.stored))
		}
	})
}

// A result the API refuses is not sent again as it was: the work fails and says why.
func TestDeliver_FailsWorkWhoseResultIsTooLarge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &reportAPI{}
		api.large = func(request *http.Request) (*http.Response, error) {
			if api.sent > 1 {
				return nil, errors.New("the refused report was sent again")
			}
			return controlAnswer(request, http.StatusRequestEntityTooLarge, tooLargeAnswer), nil
		}
		if err := api.client().Deliver(t.Context(), "wi-1", largeInventoryReport()); err != nil {
			t.Fatal(err)
		}
		if len(api.stored) != 1 || api.stored[0].Status != "failed" || api.stored[0].WorkResult != nil ||
			!strings.Contains(api.stored[0].ErrorMessage, "accepts 16.0 MiB") {
			t.Errorf("stored %+v", api.stored)
		}
	})
}

// Attempts the API never admitted do not use up a report's attempts.
func TestDeliver_CountsOnlyAdmittedAttemptsAsLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &reportAPI{refuseFirst: true}
		calls := 0
		api.large = func(request *http.Request) (*http.Response, error) {
			if calls++; calls < 10 {
				return controlAnswer(request, http.StatusBadGateway, "no upstream"), nil
			}
			return controlAnswer(request, http.StatusOK, `{}`), nil
		}
		if err := api.client().Deliver(t.Context(), "run-1", largePlanReport()); err != nil {
			t.Fatal(err)
		}
		if calls != 10 || len(api.stored) != 0 {
			t.Errorf("sent the plan %d times, and %d reports without it", calls, len(api.stored))
		}
	})
}

func TestDeliver_ComesBackWhenTheAPIAsks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &reportAPI{}
		var last time.Time
		api.large = func(request *http.Request) (*http.Response, error) {
			if !last.IsZero() {
				if waited := time.Since(last); waited < 5*time.Second || waited > 7*time.Second {
					t.Errorf("came back after %s, want five seconds and a little", waited)
				}
			}
			if last = time.Now(); api.sent == 4 {
				return controlAnswer(request, http.StatusOK, `{}`), nil
			}
			answer := controlAnswer(request, http.StatusServiceUnavailable, `{"errors":[{"code":"report-busy"}]}`)
			answer.Header = http.Header{"Retry-After": {"5"}}
			return answer, nil
		}
		if err := api.client().Deliver(t.Context(), "run-1", largePlanReport()); err != nil {
			t.Fatal(err)
		}
	})
}

// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// stateCall is one request the executor sent to a state route.
type stateCall struct {
	keep                            bool
	at                              time.Time
	sequence, digest, final, reason string
	body                            []byte
}

// stateRoutes is an API whose two state routes answer what a test scripts. answer gets the route
// and how many requests that route has had before this one, and returns a status and an error code;
// status 0 is no answer at all.
func stateRoutes(t *testing.T, answer func(keep bool, n int) (status int, code string)) (*Client, *[]stateCall) {
	t.Helper()
	client := NewClient("http://control.example.test", "job-token", "runner-1")
	var calls []stateCall
	client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		call := stateCall{
			keep: strings.HasSuffix(request.URL.Path, "/kept-state"), at: time.Now(), body: body,
			sequence: request.Header.Get(runnercontract.StateSequenceHeader), digest: request.Header.Get(runnercontract.StateDigestHeader),
			final: request.Header.Get(runnercontract.StateFinalHeader), reason: request.Header.Get(runnercontract.KeptStateReasonHeader),
		}
		if !call.keep && !strings.HasSuffix(request.URL.Path, "/state") {
			t.Errorf("request to %s, want a state route", request.URL.Path)
		}
		n := 0
		for _, earlier := range calls {
			if earlier.keep == call.keep {
				n++
			}
		}
		calls = append(calls, call)
		status, code := answer(call.keep, n)
		switch {
		case status == 0:
			return nil, errors.New("control plane unreachable")
		case status == http.StatusOK && call.keep:
			return controlAnswer(request, status, `{"meta":{"id":"kept-1"}}`), nil
		case status == http.StatusOK:
			return controlAnswer(request, status, `{}`), nil
		case code == "":
			return controlAnswer(request, status, `{"errors":[{"status":"`+fmt.Sprint(status)+`","title":"refused"}]}`), nil
		}
		return controlAnswer(request, status, `{"errors":[{"status":"`+fmt.Sprint(status)+`","code":"`+code+`","title":"refused"}]}`), nil
	})
	return client, &calls
}

func split(calls []stateCall) (uploads, keeps []stateCall) {
	for _, call := range calls {
		if call.keep {
			keeps = append(keeps, call)
		} else {
			uploads = append(uploads, call)
		}
	}
	return uploads, keeps
}

var leftBytes = []byte(`{"version":4,"serial":7,"lineage":"left by an apply"}`)

// requireKept requires that err says the state was kept for reason, and that the one keep request
// carried the bytes with their digest, the upload's sequence and the final marker.
func requireKept(t *testing.T, err error, calls []stateCall, reason string) {
	t.Helper()
	var kept *StateKeptError
	if !errors.As(err, &kept) || kept.Reason != reason || kept.ID != "kept-1" {
		t.Fatalf("SaveState = %v, want the state kept as kept-1 for %s", err, reason)
	}
	uploads, keeps := split(calls)
	if len(keeps) != 1 || len(uploads) == 0 {
		t.Fatalf("%d uploads and %d keep requests, want uploads and one keep", len(uploads), len(keeps))
	}
	sum := sha256.Sum256(leftBytes)
	keep := keeps[0]
	if !bytes.Equal(keep.body, leftBytes) || keep.digest != hex.EncodeToString(sum[:]) {
		t.Errorf("the keep request carried %d bytes with digest %q, want the state's bytes and their SHA-256", len(keep.body), keep.digest)
	}
	if keep.reason != reason || keep.final != "true" || keep.sequence != uploads[0].sequence || keep.sequence == "" {
		t.Errorf("the keep request has reason %q, final %q and sequence %q, want %q, true and the upload's sequence %q",
			keep.reason, keep.final, keep.sequence, reason, uploads[0].sequence)
	}
}

// A stopped executor has a moment left, less than the time it otherwise waits for a workspace that
// somebody else holds. It hands the state over while it still can: at once when the workspace is held
// or deleted, and after a few more attempts when another write is only passing through.
func TestSaveState_AStoppedExecutorKeepsAStateItCannotStore(t *testing.T) {
	for _, tc := range []struct {
		code   string
		within time.Duration
		stop   time.Duration // after the upload started; 0 is before it
	}{
		{runnercontract.ErrorCodeStateHeld, 6 * time.Second, 0},
		{runnercontract.ErrorCodeStateHeld, 6 * time.Second, 30 * time.Second},
		{runnercontract.ErrorCodeWorkspaceStateBusy, 21 * time.Second, 0},
		{runnercontract.ErrorCodeWorkspaceStateBusy, 21 * time.Second, 30 * time.Second},
	} {
		t.Run(fmt.Sprintf("%s, stopped after %s", tc.code, tc.stop), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, calls := stateRoutes(t, func(keep bool, _ int) (int, string) {
					if keep {
						return http.StatusOK, ""
					}
					return http.StatusConflict, tc.code
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				stopped := time.Now().Add(tc.stop)
				if tc.stop == 0 {
					cancel()
				} else {
					time.AfterFunc(tc.stop, cancel)
				}
				err := client.SaveState(ctx, "run-1", leftBytes, true, nil)
				requireKept(t, err, *calls, tc.code)
				if _, keeps := split(*calls); keeps[0].at.Sub(stopped) > tc.within {
					t.Errorf("kept %s after the stop, want within %s", keeps[0].at.Sub(stopped), tc.within)
				}
			})
		})
	}
	t.Run("a write that passes through", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, calls := stateRoutes(t, func(_ bool, n int) (int, string) {
				if n < 2 {
					return http.StatusConflict, runnercontract.ErrorCodeWorkspaceStateBusy
				}
				return http.StatusOK, ""
			})
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := client.SaveState(ctx, "run-1", leftBytes, true, nil); err != nil {
				t.Fatalf("SaveState = %v, want the state stored once the other write ended", err)
			}
			if _, keeps := split(*calls); len(keeps) != 0 {
				t.Errorf("%d keep requests, want none", len(keeps))
			}
		})
	})
}

// Temporary answers of the code table: the upload is sent again until it is stored, and nothing is
// kept.
func TestSaveState_SendsAgainOnATemporaryAnswer(t *testing.T) {
	rows := map[string]struct {
		status int
		code   string
	}{
		"409 workspace_state_busy":   {http.StatusConflict, runnercontract.ErrorCodeWorkspaceStateBusy},
		"503 state_publication_busy": {http.StatusServiceUnavailable, runnercontract.ErrorCodeStatePublicationBusy},
		"429":                        {http.StatusTooManyRequests, ""},
		"another 5xx":                {http.StatusBadGateway, ""},
		"no answer":                  {0, ""},
	}
	for name, row := range rows {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				client, calls := stateRoutes(t, func(bool, int) (int, string) {
					if time.Since(start) < 20*time.Minute {
						return row.status, row.code
					}
					return http.StatusOK, ""
				})
				if err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil); err != nil {
					t.Fatalf("SaveState = %v, want the state stored once the answer changed", err)
				}
				uploads, keeps := split(*calls)
				if len(keeps) != 0 || len(uploads) < 2 {
					t.Fatalf("%d uploads and %d keep requests, want the upload sent again and nothing kept", len(uploads), len(keeps))
				}
				for _, upload := range uploads {
					if upload.sequence != uploads[0].sequence || upload.digest != uploads[0].digest || upload.final != "true" {
						t.Fatalf("a repeat was sent with sequence %q, digest %q, final %q, want what the first carried", upload.sequence, upload.digest, upload.final)
					}
				}
			})
		})
	}
}

// Somebody else holds the workspace: the upload is sent again for two minutes and then kept. A hold
// that ends within that time lets the state in.
func TestSaveState_KeepsAStateTheWorkspaceIsHeldAgainst(t *testing.T) {
	t.Run("held for good", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, calls := stateRoutes(t, func(keep bool, _ int) (int, string) {
				if keep {
					return http.StatusOK, ""
				}
				return http.StatusConflict, runnercontract.ErrorCodeStateHeld
			})
			err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil)
			requireKept(t, err, *calls, runnercontract.ErrorCodeStateHeld)
			uploads, keeps := split(*calls)
			waited := keeps[0].at.Sub(uploads[0].at)
			if waited < 2*time.Minute || waited > 2*time.Minute+15*time.Second || len(uploads) < 3 {
				t.Errorf("kept after %s and %d uploads, want the upload sent again for two minutes", waited, len(uploads))
			}
		})
	})
	t.Run("released in time", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			client, calls := stateRoutes(t, func(bool, int) (int, string) {
				if time.Since(start) < time.Minute {
					return http.StatusConflict, runnercontract.ErrorCodeStateHeld
				}
				return http.StatusOK, ""
			})
			if err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil); err != nil {
				t.Fatalf("SaveState = %v, want the state stored once the workspace was released", err)
			}
			if _, keeps := split(*calls); len(keeps) != 0 {
				t.Errorf("%d keep requests, want none", len(keeps))
			}
		})
	})
}

// Refusals for good: the upload is sent once and the state is kept with the refusal's code.
func TestSaveState_KeepsAStateTheAPIRefusesForGood(t *testing.T) {
	rows := map[string]struct {
		status       int
		code, reason string
	}{
		"409 state-superseded":        {http.StatusConflict, runnercontract.ErrorCodeStateSuperseded, runnercontract.ErrorCodeStateSuperseded},
		"409 state_recovery_pending":  {http.StatusConflict, runnercontract.ErrorCodeStateRecoveryPending, runnercontract.ErrorCodeStateRecoveryPending},
		"413 state_publication_size":  {http.StatusRequestEntityTooLarge, runnercontract.ErrorCodeStatePublicationSize, runnercontract.ErrorCodeStatePublicationSize},
		"413 request_body_too_large":  {http.StatusRequestEntityTooLarge, runnercontract.ErrorCodeRequestBodyTooLarge, runnercontract.ErrorCodeRequestBodyTooLarge},
		"400 state_invalid":           {http.StatusBadRequest, runnercontract.ErrorCodeStateInvalid, runnercontract.ErrorCodeStateInvalid},
		"another 4xx with a code":     {http.StatusForbidden, runnercontract.ErrorCodeJobTokenRevoked, runnercontract.ErrorCodeJobTokenRevoked},
		"another 4xx without a code":  {http.StatusUnprocessableEntity, "", runnercontract.KeptStateReasonUnknown},
		"a conflict nobody defined":   {http.StatusConflict, "", runnercontract.KeptStateReasonUnknown},
		"a code this build predates":  {http.StatusConflict, "state-of-tomorrow", "state-of-tomorrow"},
		"413 without a code (legacy)": {http.StatusRequestEntityTooLarge, "", runnercontract.KeptStateReasonUnknown},
	}
	for name, row := range rows {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, calls := stateRoutes(t, func(keep bool, _ int) (int, string) {
					if keep {
						return http.StatusOK, ""
					}
					return row.status, row.code
				})
				err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil)
				requireKept(t, err, *calls, row.reason)
				if uploads, _ := split(*calls); len(uploads) != 1 {
					t.Errorf("%d uploads, want the refused one only", len(uploads))
				}
			})
		})
	}
}

// A 400 without a code is a body that was cut off, or an older API: the upload is sent again three
// times and then kept.
func TestSaveState_SendsACutOffBodyAgainThreeTimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, calls := stateRoutes(t, func(keep bool, _ int) (int, string) {
			if keep {
				return http.StatusOK, ""
			}
			return http.StatusBadRequest, ""
		})
		err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil)
		requireKept(t, err, *calls, runnercontract.KeptStateReasonUnknown)
		if uploads, _ := split(*calls); len(uploads) != 4 {
			t.Errorf("%d uploads, want the first and three more", len(uploads))
		}
	})
	synctest.Test(t, func(t *testing.T) {
		client, calls := stateRoutes(t, func(_ bool, n int) (int, string) {
			if n < 2 {
				return http.StatusBadRequest, ""
			}
			return http.StatusOK, ""
		})
		if err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil); err != nil {
			t.Fatalf("SaveState = %v, want the state stored by the third send", err)
		}
		if uploads, keeps := split(*calls); len(uploads) != 3 || len(keeps) != 0 {
			t.Errorf("%d uploads and %d keep requests, want three uploads and nothing kept", len(uploads), len(keeps))
		}
	})
}

// The keep request follows the same table for its temporary answers, and a keep the API refuses for
// good is reported as a state that was neither stored nor kept.
func TestSaveState_TheKeepRequestIsSentAgainOrReported(t *testing.T) {
	t.Run("busy, then kept", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, calls := stateRoutes(t, func(keep bool, n int) (int, string) {
				switch {
				case !keep:
					return http.StatusConflict, runnercontract.ErrorCodeStateSuperseded
				case n < 40:
					return http.StatusServiceUnavailable, runnercontract.ErrorCodeStatePublicationBusy
				}
				return http.StatusOK, ""
			})
			err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil)
			var kept *StateKeptError
			if !errors.As(err, &kept) || kept.Reason != runnercontract.ErrorCodeStateSuperseded {
				t.Fatalf("SaveState = %v, want the state kept once the API had room", err)
			}
			if _, keeps := split(*calls); len(keeps) != 41 {
				t.Errorf("%d keep requests, want the 40 refused ones and the one that was taken", len(keeps))
			}
		})
	})
	t.Run("refused for good", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, calls := stateRoutes(t, func(keep bool, _ int) (int, string) {
				if keep {
					return http.StatusRequestEntityTooLarge, runnercontract.ErrorCodeRequestBodyTooLarge
				}
				return http.StatusConflict, runnercontract.ErrorCodeStateSuperseded
			})
			err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil)
			var kept *StateKeptError
			if err == nil || errors.As(err, &kept) {
				t.Fatalf("SaveState = %v, want an error that is no kept state", err)
			}
			for _, code := range []string{runnercontract.ErrorCodeRequestBodyTooLarge, runnercontract.ErrorCodeStateSuperseded} {
				if !strings.Contains(err.Error(), code) {
					t.Errorf("SaveState = %v, want it to name %s", err, code)
				}
			}
			if uploads, keeps := split(*calls); len(uploads) != 1 || len(keeps) != 1 {
				t.Errorf("%d uploads and %d keep requests, want one of each", len(uploads), len(keeps))
			}
		})
	})
}

// Each snapshot has its own number, one above the one before, and only the upload sent after the
// engine exited is marked final.
func TestSaveState_NumbersItsSnapshots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, calls := stateRoutes(t, func(bool, int) (int, string) { return http.StatusOK, "" })
		if err := client.SaveState(t.Context(), "run-1", []byte(`{"serial":1}`), false, nil); err != nil {
			t.Fatal(err)
		}
		if err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil); err != nil {
			t.Fatal(err)
		}
		uploads, _ := split(*calls)
		if len(uploads) != 2 || uploads[0].sequence != "1" || uploads[1].sequence != "2" {
			t.Fatalf("uploads carried the sequences %+v, want 1 and 2", uploads)
		}
		if uploads[0].final != "" || uploads[1].final != "true" {
			t.Errorf("final markers %q and %q, want only the last upload marked", uploads[0].final, uploads[1].final)
		}
		sum := sha256.Sum256(leftBytes)
		if uploads[1].digest != hex.EncodeToString(sum[:]) {
			t.Errorf("digest %q, want the SHA-256 of the bytes", uploads[1].digest)
		}
	})
}

// stateFile is a file an apply left, for KeepStateFiles.
func stateFile(t *testing.T, content string) StateFile {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.WriteString(content); err != nil {
		t.Fatal(err)
	}
	return StateFile{File: file, Size: int64(len(content)), SHA256: sha256.Sum256([]byte(content)), Reason: runnercontract.ErrorCodeStateInvalid, Err: errors.New("cut off")}
}

// A final state closes the attempt, so no file is final while another one is missing.
func TestKeepStateFiles_IsFinalOnlyWhenNothingIsMissing(t *testing.T) {
	for name, tc := range map[string]struct {
		all    bool
		refuse int // the keep request that is refused, -1 for none
		final  string
		kept   bool
	}{
		"all kept":              {true, -1, "true", true},
		"the first was refused": {true, 0, "", false},
		"one could not be sent": {false, -1, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			client, calls := stateRoutes(t, func(_ bool, n int) (int, string) {
				if n == tc.refuse {
					return http.StatusRequestEntityTooLarge, runnercontract.ErrorCodeRequestBodyTooLarge
				}
				return http.StatusOK, ""
			})
			err := client.KeepStateFiles(t.Context(), "run-1", []StateFile{stateFile(t, "one"), stateFile(t, "two")}, tc.all)
			var kept *StateKeptError
			if errors.As(err, &kept) != tc.kept || err == nil {
				t.Errorf("KeepStateFiles = %v, want all kept: %t", err, tc.kept)
			}
			if _, keeps := split(*calls); len(keeps) != 2 || keeps[0].final != "" || keeps[1].final != tc.final {
				t.Errorf("sent %+v, want two, the last with final %q", keeps, tc.final)
			}
		})
	}
}

// The API answers the keep of bytes that it already stored as a state version: the answer to their
// upload was lost, and the workspace has the state.
func TestSaveState_AStateThatWasStoredAfterAllIsNotKept(t *testing.T) {
	client := NewClient("http://control.example.test", "job-token", "runner-1")
	client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
		if strings.HasSuffix(request.URL.Path, "/kept-state") {
			return controlAnswer(request, http.StatusOK, `{"meta":{"stored":true}}`), nil
		}
		return controlAnswer(request, http.StatusConflict, `{"errors":[{"code":"`+runnercontract.ErrorCodeStateSuperseded+`"}]}`), nil
	})
	if err := client.SaveState(t.Context(), "run-1", leftBytes, true, nil); err != nil {
		t.Errorf("SaveState = %v, want the state counted as stored", err)
	}
	if err := client.KeepStateFiles(t.Context(), "run-1", []StateFile{stateFile(t, "one")}, true); err != nil {
		t.Errorf("KeepStateFiles = %v, want the state counted as stored", err)
	}
}

// readSlowly reads body a little at a time and takes its time over each read.
func readSlowly(body io.Reader, pause time.Duration) error {
	buf := make([]byte, 8)
	for {
		if _, err := body.Read(buf); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		time.Sleep(pause)
	}
}

// After a stop an upload that hangs is cut off while there is time to keep the state. One that still
// moves is left alone.
func TestSaveState_AStoppedExecutorDoesNotWaitForAHangingUpload(t *testing.T) {
	for name, stop := range map[string]time.Duration{"stopped before": 0, "stopped meanwhile": 30 * time.Second} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := NewClient("http://control.example.test", "job-token", "runner-1")
				var keptAt time.Time
				client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
					if strings.HasSuffix(request.URL.Path, "/kept-state") {
						keptAt = time.Now()
						return controlAnswer(request, http.StatusOK, `{"meta":{"id":"kept-1"}}`), nil
					}
					<-request.Context().Done()
					return nil, request.Context().Err()
				})
				ctx, cancel := context.WithTimeout(t.Context(), stop)
				defer cancel()
				start := time.Now()
				err := client.SaveState(ctx, "run-1", leftBytes, true, nil)
				var kept *StateKeptError
				if !errors.As(err, &kept) || keptAt.Sub(start)-stop > 16*time.Second {
					t.Errorf("SaveState = %v, kept %s after the stop, want it kept within 16s", err, keptAt.Sub(start)-stop)
				}
			})
		})
	}
	for name, status := range map[string]int{"no connection": 0, "storage down": http.StatusServiceUnavailable} {
		t.Run("one that fails at once, "+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, calls := stateRoutes(t, func(keep bool, _ int) (int, string) {
					if keep {
						return http.StatusOK, ""
					}
					return status, ""
				})
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				start := time.Now()
				err := client.SaveState(ctx, "run-1", leftBytes, true, nil)
				var kept *StateKeptError
				if !errors.As(err, &kept) {
					t.Fatalf("SaveState = %v, want the state kept", err)
				}
				if uploads, keeps := split(*calls); len(uploads) < 3 || keeps[0].at.Sub(start) > 16*time.Second {
					t.Errorf("%d uploads and the keep after %s, want several and the keep within 16s", len(uploads), keeps[0].at.Sub(start))
				}
			})
		})
	}
	t.Run("one that moves", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := NewClient("http://control.example.test", "job-token", "runner-1")
			client.http.Transport = controlRoundTrip(func(request *http.Request) (*http.Response, error) {
				if strings.HasSuffix(request.URL.Path, "/kept-state") {
					t.Error("asked to keep a state whose upload still moved")
				}
				if err := readSlowly(request.Body, 5*time.Second); err != nil {
					return nil, err
				}
				return controlAnswer(request, http.StatusOK, `{}`), nil
			})
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := client.SaveState(ctx, "run-1", leftBytes, true, nil); err != nil {
				t.Errorf("SaveState = %v, want the slow upload finished", err)
			}
		})
	})
}

// Everything an apply left shares the one moment after a stop, which the kill grace has room for once.
func TestSaveStateAndKeepStateFiles_ShareTheTimeAfterAStop(t *testing.T) {
	file := stateFile(t, "one")
	synctest.Test(t, func(t *testing.T) {
		client, _ := outage(24*time.Hour, 0)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		start := time.Now()
		_ = client.SaveState(ctx, "run-1", leftBytes, false, nil)
		_ = client.KeepStateFiles(ctx, "run-1", []StateFile{file}, false)
		if took := time.Since(start); took > stateAfterStop {
			t.Errorf("the state's deliveries took %s after the stop, want at most %s", took, stateAfterStop)
		}
	})
}

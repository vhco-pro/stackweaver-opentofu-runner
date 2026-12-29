// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	k8s "github.com/michielvha/stackweaver/core/runnerdriver/kubernetes"
	"github.com/michielvha/stackweaver/core/settings"
)

// A hosted launcher's engine or node is shared by the organizations it serves, so there a run
// image is pulled with the job's own credential on every job, whatever the policy says about an
// image that is already present. Never stays never: such a launcher pulls nothing, and every image
// on its engine is one its operator put there. A launcher of an agent pool serves one organization
// and keeps its policy.
func TestRunImagePull(t *testing.T) {
	for _, tc := range []struct {
		policy PullPolicy
		hosted bool
		want   PullPolicy
	}{
		{PullAlways, true, PullAlways},
		{PullMissing, true, PullAlways},
		{"", true, PullAlways},
		{PullNever, true, PullNever},
		{PullAlways, false, PullAlways},
		{PullMissing, false, PullMissing},
		{"", false, ""},
		{PullNever, false, PullNever},
	} {
		if got := RunImagePull(tc.policy, tc.hosted); got != tc.want {
			t.Errorf("RunImagePull(%q, hosted %t) = %q, want %q", tc.policy, tc.hosted, got, tc.want)
		}
	}
}

// With the policy missing and the image on the engine, a hosted launcher still pulls a run image
// with the job's credential and refuses the job when the pull is refused; it does not run the copy
// the engine holds. Its own job image, and a run image on an agent pool's launcher, are not pulled.
func TestHostedLauncherPullsARunImageThatIsPresent(t *testing.T) {
	const run, job = "registry.example.test/acme/tools:1", "registry.example.test/platform/job:1"
	auth := &RegistryAuth{Username: "u", Password: "p"}
	pulled := func(s *scriptedEngine) []string {
		var out []string
		for _, call := range s.calls {
			if strings.HasPrefix(call, "PULL ") {
				out = append(out, call)
			}
		}
		return out
	}

	s := &scriptedEngine{}
	d := scriptedDriver(t, s)
	d.Hosted, d.JobImagePull = true, PullMissing
	if _, err := d.ensureRunImage(t.Context(), run, auth, false, nil); err != nil {
		t.Fatalf("ensureRunImage: %v", err)
	}
	if got := pulled(s); !slices.Equal(got, []string{"PULL registry.example.test/acme/tools:1 with a credential"}) {
		t.Errorf("a hosted launcher pulled %v, want the run image with the job's credential", got)
	}
	if _, err := d.ensureImage(t.Context(), job, d.JobImagePull, nil, true, nil); err != nil || len(pulled(s)) != 1 {
		t.Errorf("the launcher's own job image was pulled although it is present: %v, %v", pulled(s), err)
	}

	// A refused pull refuses the job, with a reason that says what a hosted launcher needs.
	s = &scriptedEngine{refuse: map[string]bool{"PULL registry.example.test/acme/tools:1": true}}
	d = scriptedDriver(t, s)
	d.Hosted, d.JobImagePull = true, PullMissing
	_, err := d.ensureRunImage(t.Context(), run, nil, false, nil)
	if err == nil {
		t.Fatal("a run image whose pull was refused ran from the engine's copy")
	}
	if reason := runImageRefusal(run, d.Hosted, d.JobImagePull); !strings.Contains(reason, run) || !strings.Contains(reason, "before every job") || !strings.Contains(reason, "RUNNER_JOB_IMAGE_PULL=never") {
		t.Errorf("the refusal %q does not say that the image is pulled before every job and how an engine without registry access is set up", reason)
	}

	// A launcher of an agent pool keeps the policy.
	s = &scriptedEngine{}
	d = scriptedDriver(t, s)
	d.JobImagePull = PullMissing
	if _, err := d.ensureRunImage(t.Context(), run, auth, false, nil); err != nil || len(pulled(s)) != 0 {
		t.Errorf("an agent pool's launcher pulled %v (%v), want the image it holds", pulled(s), err)
	}
	if reason := runImageRefusal(run, false, PullMissing); strings.Contains(reason, "before every job") {
		t.Errorf("an agent pool's refusal %q speaks of a pull before every job", reason)
	}
}

func TestContainerReportsImagePullReasons(t *testing.T) {
	const image = "registry.example.test/team/runner:1"
	for _, tc := range []struct{ response, reason string }{
		{"manifest unknown", "not found"},
		{"unauthorized: authentication required", "access refused"},
		{dockerPullDenied, "access refused"},
		{"dial tcp: i/o timeout", "registry not reachable"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			for _, custom := range []bool{false, true} {
				s := &scriptedEngine{pullError: tc.response + " private-registry-response"}
				d := scriptedDriver(t, s)
				d.JobImages = map[string]string{"tofu": image}
				d.ExecutorPath = "/executor"
				d.AllowRoot = true
				d.JobImagePull = PullAlways
				req := Request{JobID: "run-fixture", Kind: "tofu", Image: image, RunImage: custom}
				_, err := d.Place(t.Context(), req)
				var unavailable *UnavailableError
				if err == nil || errors.As(err, &unavailable) == custom {
					t.Fatalf("custom = %t: placement error = %v", custom, err)
				}
				var reported interface{ ImagePullError() models.ImagePull }
				if want := "Pulling image " + image + ": " + tc.reason; !errors.As(err, &reported) || reported.ImagePullError().Message(true) != want {
					t.Errorf("custom = %t: placement lacks safe reason %q", custom, want)
				}
				s.mu.Lock()
				s.pullError = ""
				s.mu.Unlock()
				if _, err := d.Place(t.Context(), req); err != nil {
					t.Fatalf("placing after the pull recovers: %v", err)
				}
			}
		})
	}
}

type silentPullTransport struct{}

func (silentPullTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodPost {
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
	}
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestContainerReportsNoPullProgressBeforeItsStallTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const image = "registry.example.test/platform/runner:1"
		d := &Container{JobImages: map[string]string{"tofu": image}, JobImagePull: PullAlways}
		d.e = &engine{http: &http.Client{Transport: silentPullTransport{}}}
		report := make(chan string, 1)
		done := make(chan error, 1)
		go func() {
			_, err := d.Place(t.Context(), Request{Kind: "tofu", ReportImagePull: func(pull models.ImagePull) {
				report <- pull.Image + ": " + pull.Reason
			}})
			done <- err
		}()
		time.Sleep(31 * time.Second)
		select {
		case got := <-report:
			if want := image + ": no pull progress"; got != want {
				t.Errorf("pull notice = %q, want %q", got, want)
			}
		default:
			t.Error("no pull notice after 31 seconds")
		}
		select {
		case err := <-done:
			t.Fatalf("placement ended before its stall timeout: %v", err)
		default:
		}
		if err := <-done; !errors.Is(err, errPullStalled) {
			t.Fatalf("placement at its stall timeout = %v", err)
		}
	})
}

type twoImagePullTransport struct {
	resumeRunImage <-chan struct{}
}

func (tr twoImagePullTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Query().Get("fromImage") == "registry.example.test/team/runner" {
		<-tr.resumeRunImage
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
	return silentPullTransport{}.RoundTrip(req)
}

func TestContainerClearsCustomImageWaitBeforePullingPlatformImage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const custom = "registry.example.test/team/runner:1"
		const platform = "registry.example.test/platform/runner:1"
		resume := make(chan struct{})
		d := &Container{JobImages: map[string]string{"tofu": platform}, JobImagePull: PullAlways}
		d.e = &engine{http: &http.Client{Transport: twoImagePullTransport{resumeRunImage: resume}}}
		notices := make(chan models.ImagePull, 4)
		go func() {
			_, _ = d.Place(t.Context(), Request{Kind: "tofu", Image: custom, RunImage: true, ReportImagePull: func(pull models.ImagePull) {
				notices <- pull
			}})
		}()

		wantNotice := func(stage string, want models.ImagePull) {
			t.Helper()
			synctest.Wait()
			select {
			case got := <-notices:
				if got != want {
					t.Errorf("notice %s = %+v, want %+v", stage, got, want)
				}
			default:
				t.Errorf("no notice %s, want %+v", stage, want)
			}
		}

		time.Sleep(31 * time.Second)
		wantNotice("during the custom pull", models.ImagePull{Image: custom, Reason: "no pull progress"})
		close(resume)
		wantNotice("at the start of the platform pull", models.ImagePull{})
		time.Sleep(31 * time.Second)
		wantNotice("during the platform pull", models.ImagePull{Image: platform, Reason: "no pull progress"})
	})
}

// The container engine accepts image names the API's rule does not, and the API refuses a report that
// holds one. A wait then leaves the name out, as the report of a failed pull does.
func TestImageWaitLeavesOutANameTheAPIRefuses(t *testing.T) {
	const image = "registry.example.test/team/run__ner:1"
	if settings.ValidImageReference(image) {
		t.Fatalf("%s is a valid reference; the test needs one the API refuses", image)
	}
	t.Run("container", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := &Container{JobImages: map[string]string{"tofu": image}, JobImagePull: PullAlways}
			d.e = &engine{http: &http.Client{Transport: silentPullTransport{}}}
			notices := make(chan models.ImagePull, 4)
			go func() {
				_, _ = d.Place(t.Context(), Request{Kind: "tofu", ReportImagePull: func(pull models.ImagePull) { notices <- pull }})
			}()
			time.Sleep(31 * time.Second)
			select {
			case got := <-notices:
				if want := (models.ImagePull{Reason: "no pull progress"}); got != want {
					t.Errorf("pull notice = %+v, want %+v", got, want)
				}
			default:
				t.Error("no pull notice after 31 seconds")
			}
		})
	})
	t.Run("kubernetes", func(t *testing.T) {
		var status k8s.ContainerStatus
		if err := json.Unmarshal([]byte(`{"name":"executor","state":{"waiting":{"reason":"ContainerCreating"}}}`), &status); err != nil {
			t.Fatal(err)
		}
		if got, want := pendingContainerImage(image, status), (models.ImagePull{Reason: "image not ready"}); got != want {
			t.Errorf("pending image = %+v, want %+v", got, want)
		}
	})
}

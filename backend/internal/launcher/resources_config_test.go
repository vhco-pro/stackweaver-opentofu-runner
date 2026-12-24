// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"maps"
	"math/big"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
)

// resourceVars are the six resource variables, in the order an error names them.
var resourceVars = []string{
	EnvJobCPURequest, EnvJobCPULimit, EnvJobMemoryRequest, EnvJobMemoryLimit,
	EnvJobEphemeralStorageRequest, EnvJobEphemeralStorageLimit,
}

// harnessValues are the six values the kind harness sets in the launcher's environment.
var harnessValues = map[string]string{
	EnvJobCPURequest: "250m", EnvJobCPULimit: "2",
	EnvJobMemoryRequest: "512Mi", EnvJobMemoryLimit: "2Gi",
	EnvJobEphemeralStorageRequest: "1Gi", EnvJobEphemeralStorageLimit: "8Gi",
}

func kubeConfigFrom(t *testing.T, env map[string]string) (Config, error) {
	t.Helper()
	full := map[string]string{EnvDriver: driver.NameKubernetes}
	maps.Copy(full, env)
	return configFrom(t, full)
}

func mustContain(t *testing.T, err error, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want one naming %v", parts)
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("error %q does not name %s", err, p)
		}
	}
}

// A refused resource value stops ConfigFromEnv with an error naming the variable; an accepted one is
// stored in Config.JobResources with its magnitude (hosted job pod resources, AC-06).
func TestResourceSettingsAreValidated(t *testing.T) {
	pad := func(n int) string { return strings.Repeat("0", n-2) + "1m" }
	refused := []struct {
		env  map[string]string
		name string
	}{
		{map[string]string{EnvJobCPULimit: "two"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "0"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "-1"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "0.0001"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "1.0001"}, EnvJobCPULimit},
		{map[string]string{EnvJobMemoryLimit: "1.5"}, EnvJobMemoryLimit},
		{map[string]string{EnvJobMemoryLimit: "7000K"}, EnvJobMemoryLimit},
		{map[string]string{EnvJobMemoryLimit: "9300000000000000000"}, EnvJobMemoryLimit},
		{map[string]string{EnvJobEphemeralStorageRequest: "0"}, EnvJobEphemeralStorageRequest},
		{map[string]string{EnvJobEphemeralStorageLimit: "7000K"}, EnvJobEphemeralStorageLimit},
		{map[string]string{EnvJobMemoryRequest: "4Gi", EnvJobMemoryLimit: "2Gi"}, EnvJobMemoryRequest},
		{map[string]string{EnvJobCPURequest: "3", EnvJobCPULimit: "2"}, EnvJobCPURequest},
		{map[string]string{EnvJobEphemeralStorageRequest: "9Gi", EnvJobEphemeralStorageLimit: "8Gi"}, EnvJobEphemeralStorageRequest},
		{map[string]string{EnvJobMemoryLimit: "8Ei"}, EnvJobMemoryLimit},
		{map[string]string{EnvJobCPULimit: "9223372036854775808m"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "500u"}, EnvJobCPULimit},
		{map[string]string{EnvJobMemoryLimit: "1500m"}, EnvJobMemoryLimit},
		{map[string]string{EnvJobCPULimit: "1/2"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "0x10"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "1p2"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "1e999999999"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: "2.5e2m"}, EnvJobCPULimit},
		{map[string]string{EnvJobCPULimit: pad(65)}, EnvJobCPULimit},
		{map[string]string{EnvJobMemoryLimit: "0.00000000000000088817841970012523233890533447265625Ei"}, EnvJobMemoryLimit},
	}
	for _, tc := range refused {
		_, err := kubeConfigFrom(t, tc.env)
		mustContain(t, err, tc.name)
	}
	accepted := []struct {
		name, value, want string // want: the value in cores or bytes
	}{
		{EnvJobCPULimit, "1m", "1/1000"},
		{EnvJobCPULimit, pad(64), "1/1000"},
		{EnvJobCPULimit, "250m", "1/4"},
		{EnvJobCPULimit, "2", "2"},
		{EnvJobCPULimit, "1e3", "1000"},
		{EnvJobCPULimit, "2.5e-1", "1/4"},
		{EnvJobCPULimit, "1000u", "1/1000"},
		{EnvJobCPULimit, "9223372036854775807m", "9223372036854775807/1000"},
		{EnvJobMemoryLimit, "512Mi", "536870912"},
		{EnvJobMemoryLimit, "1000000u", "1"},
		{EnvJobMemoryLimit, "7Ei", "8070450532247928832"},
		{EnvJobMemoryLimit, "0.5" + strings.Repeat("0", 40) + "Ei", "576460752303423488"},
		{EnvJobEphemeralStorageLimit, "8Gi", "8589934592"},
	}
	for _, tc := range accepted {
		cfg, err := kubeConfigFrom(t, map[string]string{tc.name: tc.value})
		if err != nil {
			t.Errorf("%s=%q refused: %v", tc.name, tc.value, err)
			continue
		}
		stored := jobResourceValue(cfg.JobResources, tc.name)
		got, err := driver.ParseSetting(kindOf(tc.name), stored)
		want, _ := new(big.Rat).SetString(tc.want)
		if err != nil || got.Cmp(want) != 0 {
			t.Errorf("%s=%q stored as %q (%v), want magnitude %s", tc.name, tc.value, stored, got, tc.want)
		}
	}
	for _, blank := range []string{"", "   "} {
		cfg, err := kubeConfigFrom(t, map[string]string{EnvJobCPULimit: blank})
		if err != nil || cfg.JobResources != (driver.Resources{}) {
			t.Errorf("%s=%q: %v, %+v, want accepted as unset", EnvJobCPULimit, blank, err, cfg.JobResources)
		}
	}
	cfg, err := kubeConfigFrom(t, harnessValues)
	if err != nil {
		t.Fatal(err)
	}
	want := driver.Resources{
		CPURequest: "250m", CPULimit: "2", MemoryRequest: "512Mi", MemoryLimit: "2Gi",
		EphemeralStorageRequest: "1Gi", EphemeralStorageLimit: "8Gi",
	}
	if cfg.JobResources != want {
		t.Errorf("job resources = %+v, want %+v", cfg.JobResources, want)
	}
}

// strictEnv is an otherwise valid effective hosted strict Kubernetes launcher.
func strictEnv(env map[string]string) func(string) string {
	full := map[string]string{
		EnvServer: "https://api.test", EnvHosted: "1", EnvHostedSecret: "s", EnvHostedStrict: "1",
		EnvDriver: driver.NameKubernetes,
	}
	maps.Copy(full, env)
	return envOf(full)
}

// In effective hosted strict mode a Kubernetes-driver launcher needs all three limits, and one
// error names every invalid and every missing setting (AC-07).
func TestStrictHostedNeedsAllThreeLimits(t *testing.T) {
	limits := map[string]string{EnvJobCPULimit: "2", EnvJobMemoryLimit: "2Gi", EnvJobEphemeralStorageLimit: "8Gi"}
	for _, name := range []string{EnvJobCPULimit, EnvJobMemoryLimit, EnvJobEphemeralStorageLimit} {
		for _, v := range []*string{nil, ptrTo(""), ptrTo("  ")} {
			env := maps.Clone(limits)
			if v == nil {
				delete(env, name)
			} else {
				env[name] = *v
			}
			_, err := ConfigFromEnv(bothExecutors(), strictEnv(env))
			mustContain(t, err, name)
		}
	}
	_, err := ConfigFromEnv(bothExecutors(), strictEnv(nil))
	mustContain(t, err, EnvJobCPULimit, EnvJobMemoryLimit, EnvJobEphemeralStorageLimit)
	_, err = ConfigFromEnv(bothExecutors(), strictEnv(map[string]string{EnvJobEphemeralStorageLimit: "0"}))
	mustContain(t, err, EnvJobEphemeralStorageLimit, EnvJobCPULimit, EnvJobMemoryLimit)
	if _, err := ConfigFromEnv(bothExecutors(), strictEnv(limits)); err != nil {
		t.Errorf("all three limits: %v", err)
	}
	withBlankRequest := maps.Clone(limits)
	withBlankRequest[EnvJobCPURequest] = ""
	if _, err := ConfigFromEnv(bothExecutors(), strictEnv(withBlankRequest)); err != nil {
		t.Errorf("three limits with a blank CPU request: %v", err)
	}
	if _, err := ConfigFromEnv(bothExecutors(), strictEnv(map[string]string{EnvHostedStrict: "false"})); err != nil {
		t.Errorf("strict explicitly false with no limits: %v", err)
	}
	// A customer pool launcher with only the strict flag is not in effective hosted strict mode.
	if _, err := kubeConfigFrom(t, map[string]string{EnvHostedStrict: "1"}); err != nil {
		t.Errorf("customer launcher with only %s: %v", EnvHostedStrict, err)
	}
}

func ptrTo(s string) *string { return &s }

// A container launcher takes the three limits as its jobs' defaults and refuses the requests, which a
// container engine does not have. Strict hosted isolation needs every limit.
func TestContainerDriverTakesTheLimits(t *testing.T) {
	stubToolchains(t, "tofu", "ansible")
	limits := map[string]string{EnvDriver: driver.NameContainer, EnvJobCPULimit: "2", EnvJobMemoryLimit: "2Gi", EnvJobEphemeralStorageLimit: "8Gi"}
	cfg, err := configFrom(t, limits)
	if err != nil || cfg.JobResources != (driver.Resources{CPULimit: "2", MemoryLimit: "2Gi", EphemeralStorageLimit: "8Gi"}) {
		t.Errorf("resources = %+v (%v), want the three limits", cfg.JobResources, err)
	}
	withRequest := maps.Clone(limits)
	withRequest[EnvJobMemoryRequest] = "1Gi"
	_, err = configFrom(t, withRequest)
	mustContain(t, err, EnvJobMemoryRequest+`="1Gi"`, "Kubernetes driver")
	_, err = configFrom(t, map[string]string{EnvDriver: driver.NameContainer, EnvJobMemoryLimit: "lots"})
	mustContain(t, err, EnvJobMemoryLimit+`="lots"`)
	_, err = configFrom(t, map[string]string{EnvDriver: driver.NameContainer, EnvHosted: "1", EnvHostedSecret: "s", EnvHostedStrict: "1", EnvJobCPULimit: "2"})
	mustContain(t, err, EnvJobMemoryLimit, EnvJobEphemeralStorageLimit)
}

// An in-process launcher refuses any resource variable set, naming each with its value, before
// toolchain discovery; blank values and the existing RUNNER_JOB_* variables are accepted (AC-16,
// AC-06).
func TestInProcessDriverRefusesResourceVariables(t *testing.T) {
	for _, drv := range []string{driver.NameInProcess} {
		t.Run(drv, func(t *testing.T) {
			// Refusal cases: no toolchain on PATH, so the refusal must come before discovery.
			stubToolchains(t)
			for _, name := range resourceVars {
				_, err := configFrom(t, map[string]string{EnvDriver: drv, name: harnessValues[name]})
				mustContain(t, err, name+`="`+harnessValues[name]+`"`, "Kubernetes driver")
			}
			all := map[string]string{EnvDriver: drv}
			maps.Copy(all, harnessValues)
			_, err := configFrom(t, all)
			parts := []string{}
			for _, name := range resourceVars {
				parts = append(parts, name+`="`+harnessValues[name]+`"`)
			}
			mustContain(t, err, parts...)
			// Accepted cases run on working toolchains.
			stubToolchains(t, "tofu", "ansible")
			for _, env := range []map[string]string{
				{EnvJobImagePull: "always", EnvJobUID: "1001"},
				{EnvJobCPULimit: ""},
				{EnvJobCPULimit: "   "},
			} {
				env[EnvDriver] = drv
				if _, err := configFrom(t, env); err != nil {
					t.Errorf("%v: %v", env, err)
				}
			}
		})
	}
}

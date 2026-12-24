// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"cmp"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// The job resource variables: the requests and limits of every job pod a Kubernetes-driver
// launcher places (hosted job pod resources), and the limits of every job container of a
// container-driver launcher. The binary has no defaults for them; the operator
// sets them in the launcher's environment.
const (
	EnvJobCPURequest              = "RUNNER_JOB_CPU_REQUEST"
	EnvJobCPULimit                = "RUNNER_JOB_CPU_LIMIT"
	EnvJobMemoryRequest           = "RUNNER_JOB_MEMORY_REQUEST"
	EnvJobMemoryLimit             = "RUNNER_JOB_MEMORY_LIMIT"
	EnvJobEphemeralStorageRequest = "RUNNER_JOB_EPHEMERAL_STORAGE_REQUEST"
	EnvJobEphemeralStorageLimit   = "RUNNER_JOB_EPHEMERAL_STORAGE_LIMIT"
)

// kindOf is the resource a job resource variable sizes.
func kindOf(name string) driver.ResourceKind {
	switch name {
	case EnvJobCPURequest, EnvJobCPULimit:
		return driver.CPU
	case EnvJobMemoryRequest, EnvJobMemoryLimit:
		return driver.Memory
	default:
		return driver.EphemeralStorage
	}
}

// jobResourceValue is the field of r a job resource variable sets.
func jobResourceValue(r driver.Resources, name string) string {
	switch name {
	case EnvJobCPURequest:
		return r.CPURequest
	case EnvJobCPULimit:
		return r.CPULimit
	case EnvJobMemoryRequest:
		return r.MemoryRequest
	case EnvJobMemoryLimit:
		return r.MemoryLimit
	case EnvJobEphemeralStorageRequest:
		return r.EphemeralStorageRequest
	default:
		return r.EphemeralStorageLimit
	}
}

// jobResourcePairs are the request and limit variables of each resource.
var jobResourcePairs = [][2]string{
	{EnvJobCPURequest, EnvJobCPULimit},
	{EnvJobMemoryRequest, EnvJobMemoryLimit},
	{EnvJobEphemeralStorageRequest, EnvJobEphemeralStorageLimit},
}

// jobResourcesFromEnv reads the six job resource variables into cfg.JobResources. A variable that
// is absent, empty or only whitespace is unset. The Kubernetes driver takes all six and the container
// driver the three limits; a driver refuses the others, naming each set variable with its value. Each
// value must be a valid setting (driver.ParseSetting), a request must not exceed its limit,
// and in effective hosted strict mode all three limits must be set. Every problem is reported in
// one error. It runs before the driver is built and before toolchain discovery, so a refused value
// never starts a driver or registers.
func jobResourcesFromEnv(cfg *Config, getenv func(string) string) error {
	set := map[string]string{}
	var names []string
	for _, pair := range jobResourcePairs {
		for _, name := range pair {
			if v := strings.TrimSpace(getenv(name)); v != "" {
				set[name] = v
				names = append(names, name)
			}
		}
	}
	name := firstOf(getenv(EnvDriver), driver.NameInProcess)
	var refused []string
	for _, pair := range jobResourcePairs {
		if set[pair[0]] != "" && name != driver.NameKubernetes {
			refused = append(refused, fmt.Sprintf("%s=%q", pair[0], set[pair[0]]))
		}
		if set[pair[1]] != "" && name != driver.NameKubernetes && name != driver.NameContainer {
			refused = append(refused, fmt.Sprintf("%s=%q", pair[1], set[pair[1]]))
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("%s: the job requests apply to the Kubernetes driver and the job limits to the Kubernetes driver and the container driver (%s=%s)",
			strings.Join(refused, ", "), EnvDriver, name)
	}
	if name == driver.NameInProcess {
		return nil
	}
	var problems []string
	values := map[string]*big.Rat{}
	for _, name := range names {
		v, err := driver.ParseSetting(kindOf(name), set[name])
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s=%q %v", name, set[name], err))
			continue
		}
		values[name] = v
	}
	for _, pair := range jobResourcePairs {
		req, lim := values[pair[0]], values[pair[1]]
		if req != nil && lim != nil && req.Cmp(lim) > 0 {
			problems = append(problems, fmt.Sprintf("%s=%q exceeds %s=%q", pair[0], set[pair[0]], pair[1], set[pair[1]]))
		}
	}
	if truthy(getenv(EnvHosted)) && truthy(getenv(EnvHostedStrict)) {
		var missing []string
		for _, pair := range jobResourcePairs {
			if set[pair[1]] == "" {
				missing = append(missing, pair[1])
			}
		}
		if len(missing) > 0 {
			problems = append(problems, fmt.Sprintf("strict hosted isolation (%s) needs every job limit set: %s is unset",
				EnvHostedStrict, strings.Join(missing, ", ")))
		}
	}
	if len(problems) > 0 {
		return errors.New("job resource settings: " + strings.Join(problems, "; "))
	}
	cfg.JobResources = driver.Resources{
		CPURequest: set[EnvJobCPURequest], CPULimit: set[EnvJobCPULimit],
		MemoryRequest: set[EnvJobMemoryRequest], MemoryLimit: set[EnvJobMemoryLimit],
		EphemeralStorageRequest: set[EnvJobEphemeralStorageRequest], EphemeralStorageLimit: set[EnvJobEphemeralStorageLimit],
	}
	return nil
}

// placementResources are a claim's resources on the given driver. The in-process driver gets the
// pool's settings alone. On the container driver a pool limit replaces the launcher's default. The
// Kubernetes driver
// starts from the launcher's defaults: a pool limit that is set replaces that limit, forwarded as
// the pool's string except that a readable memory value's uppercase K is written as k; a request
// above its effective limit, compared exactly, takes the limit's string; and for a pool value the
// pool grammar of its resource cannot read, the limit is forwarded unchanged and that resource's request omitted,
// so no request reaches the pod uncompared with its limit.
func placementResources(driverName string, defaults driver.Resources, pool *runnercontract.PoolSettings) driver.Resources {
	if driverName != driver.NameKubernetes {
		var r driver.Resources
		if driverName == driver.NameContainer {
			r = defaults
		}
		if pool != nil {
			r.CPULimit, r.MemoryLimit = cmp.Or(pool.CPULimit, r.CPULimit), cmp.Or(pool.MemoryLimit, r.MemoryLimit)
			r.Required = pool.LimitsRequired
		}
		return r
	}
	r := defaults
	if pool == nil {
		return r
	}
	r.Required = pool.LimitsRequired
	clamp := func(kind driver.ResourceKind, poolLimit string, request, limit *string) {
		if poolLimit == "" {
			return
		}
		*limit = poolLimit
		if kind == driver.Memory {
			*limit = driver.KubernetesSpelling(poolLimit)
		}
		lim, ok := driver.ParsePool(kind, poolLimit)
		if !ok {
			*request = ""
			return
		}
		if *request == "" {
			return
		}
		// The defaults were validated at start, so the request reads.
		if req, err := driver.ParseSetting(kind, *request); err != nil || req.Cmp(lim) > 0 {
			*request = *limit
		}
	}
	clamp(driver.CPU, pool.CPULimit, &r.CPURequest, &r.CPULimit)
	clamp(driver.Memory, pool.MemoryLimit, &r.MemoryRequest, &r.MemoryLimit)
	return r
}

// placementResources are the resources of this launcher's next claim for a job of pool.
func (l *Launcher) placementResources(pool *runnercontract.PoolSettings) driver.Resources {
	r := placementResources(l.driver.Name(), l.cfg.JobResources, pool)
	// Strict hosted isolation needs the limits at start, so they have to hold.
	if l.cfg.Strict && l.driver.Name() == driver.NameContainer {
		r.Required = true
	}
	return r
}

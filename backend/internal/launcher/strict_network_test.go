// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
)

// networksCreated names the sockets of the fake engines that were asked to create a network.
var networksCreated sync.Map

// noCgroupLimits makes a fake engine one that cannot limit a container.
const noCgroupLimits = "no-cgroup-limits"

// fakeEngineSocket is a Docker engine at a unix socket that answers what programming the jobs network
// asks and keeps the firewall script it is given.
func fakeEngineSocket(t *testing.T, securityOptions ...string) (socket string, script func() string) {
	t.Helper()
	var mu sync.Mutex
	written := ""
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/info"):
			_, _ = io.WriteString(w, `{"MemoryLimit":`+strconv.FormatBool(!slices.Contains(securityOptions, noCgroupLimits))+`,"SecurityOptions":["`+strings.Join(securityOptions, `","`)+`"]}`)
		case strings.HasSuffix(r.URL.Path, "/version"):
			_, _ = io.WriteString(w, `{}`)
		case strings.HasSuffix(r.URL.Path, "/networks/jobs"):
			_, _ = io.WriteString(w, `{"Name":"jobs","IPAM":{"Config":[{"Subnet":"172.30.0.0/16","Gateway":"172.30.0.1"}]}}`)
		case strings.HasSuffix(r.URL.Path, "/networks/create"):
			networksCreated.Store(socket, true)
			_, _ = io.WriteString(w, `{"Id":"n"}`)
		case strings.HasSuffix(r.URL.Path, "/networks/new-jobs"):
			w.WriteHeader(http.StatusNotFound)
		case strings.HasSuffix(r.URL.Path, "/networks"):
			_, _ = io.WriteString(w, `[]`)
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			var cfg struct{ Cmd []string }
			_ = json.NewDecoder(r.Body).Decode(&cfg)
			mu.Lock()
			written = strings.Join(cfg.Cmd, " ")
			mu.Unlock()
			_, _ = io.WriteString(w, `{"Id":"writer"}`)
		case strings.HasSuffix(r.URL.Path, "/wait"):
			_, _ = io.WriteString(w, `{"StatusCode":0}`)
		default:
			_, _ = io.WriteString(w, `[]`)
		}
	})
	socket = engineSocketPath(t)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return socket, func() string {
		mu.Lock()
		defer mu.Unlock()
		return written
	}
}

// Under strict hosted isolation a job reaches no private range but for the allowed endpoints, and a
// launcher whose engine cannot firewall the jobs network does not start.
func TestStrictDeniesThePrivateRanges(t *testing.T) {
	for _, strict := range []bool{true, false} {
		socket, script := fakeEngineSocket(t)
		env := map[string]string{EnvDriver: "container", EnvSocket: socket, EnvNetwork: "jobs", EnvAllowTCP: "10.1.2.3:5000", EnvDenyCIDRs: "203.0.113.0/24"}
		cfg := Config{Strict: strict, ServerURL: "https://192.0.2.1", JobImages: map[string]string{"tofu": "platform:1"}, FirewallImage: "tools:1"}
		if _, err := DriverFromEnv(t.Context(), bothExecutors(), cfg, func(k string) string { return env[k] }); err != nil {
			t.Fatalf("strict %t: %v", strict, err)
		}
		if !strings.Contains(script(), "-d 203.0.113.0/24 -j REJECT") {
			t.Errorf("strict %t: the configured range is not denied", strict)
		}
		allowed := strings.Index(script(), "--ctorigdst 10.1.2.3 --ctorigdstport 5000 -j ACCEPT")
		for _, cidr := range driver.PrivateCIDRs {
			denied := strings.Index(script(), "-d "+cidr+" -j REJECT")
			if (denied >= 0) != strict {
				t.Errorf("strict %t: %s denied = %t", strict, cidr, denied >= 0)
			}
			if strict && (allowed < 0 || allowed > denied) {
				t.Errorf("the allowed endpoint does not precede the denial of %s", cidr)
			}
		}
	}
	socket, _ := fakeEngineSocket(t, "name=rootless")
	env := map[string]string{EnvDriver: "container", EnvSocket: socket, EnvNetwork: "jobs"}
	if _, err := DriverFromEnv(t.Context(), bothExecutors(), Config{Strict: true, ServerURL: "https://192.0.2.1"}, func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "rootless") {
		t.Errorf("DriverFromEnv on a rootless engine = %v, want it refused under strict hosted isolation", err)
	}
}

// RUNNER_JOB_USER is held to the same rule as an image's user, at start.
func TestJobUserSettingMustBeNumeric(t *testing.T) {
	for user, ok := range map[string]bool{"1500": true, "1500:1500": true, "00": false, "app": false} {
		env := map[string]string{EnvDriver: "container", EnvJobUser: user}
		_, err := DriverFromEnv(t.Context(), bothExecutors(), Config{}, func(k string) string { return env[k] })
		if (err == nil) != ok {
			t.Errorf("%s=%s: %v", EnvJobUser, user, err)
		}
	}
}

// Both drivers take their denied ranges from deniedCIDRs; the private ranges are spelled out here.
func TestDeniedCIDRs(t *testing.T) {
	if got := strings.Join(deniedCIDRs(" 203.0.113.0/24,, ", false), ","); got != "203.0.113.0/24" {
		t.Errorf("not strict: %s", got)
	}
	if got, want := strings.Join(deniedCIDRs("203.0.113.0/24", true), ","), "203.0.113.0/24,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7"; got != want {
		t.Errorf("strict: %s, want %s", got, want)
	}
}

// A launcher that its own settings or the engine rule out changes nothing on the engine's host: it
// creates no network and writes no firewall rules before it refuses to start.
func TestARefusedLauncherTouchesNoHost(t *testing.T) {
	for name, c := range map[string]struct {
		env     map[string]string
		engine  []string
		refusal string
	}{
		"host identity":      {env: map[string]string{EnvNetworkMode: NetworkHostIdentity}, refusal: "host-identity"},
		"no enforced limits": {engine: []string{noCgroupLimits}, refusal: "cannot enforce"},
		"rootless":           {engine: []string{"name=rootless"}, refusal: "rootless"},
	} {
		t.Run(name, func(t *testing.T) {
			socket, script := fakeEngineSocket(t, c.engine...)
			env := map[string]string{
				EnvServer: "https://192.0.2.1", "STACKWEAVER_HOSTED": "1", EnvHostedSecret: "secret", EnvHostedStrict: "true", EnvEngines: "tofu",
				EnvDriver: driver.NameContainer, EnvSocket: socket, EnvNetwork: "new-jobs",
				EnvJobCPULimit: "2", EnvJobMemoryLimit: "2Gi", EnvJobEphemeralStorageLimit: "8Gi",
			}
			maps.Copy(env, c.env)
			l, err := buildLauncher(t.Context(), bothExecutors(), envOf(env), nil, DriverFromEnv, t.Logf, t.Logf)
			if err == nil {
				err = l.checkConfig()
			}
			if err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Fatalf("start = %v, want a refusal naming %q", err, c.refusal)
			}
			if script() != "" {
				t.Error("the firewall was programmed before the refusal")
			}
			if _, created := networksCreated.Load(socket); created {
				t.Error("the jobs network was created before the refusal")
			}
		})
	}
}

// engineSocketPath is a path for a fake engine's socket. A socket's path has a length limit, which a
// test's own directory passes when the test has a long name.
func engineSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

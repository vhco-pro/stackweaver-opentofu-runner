// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package launcher

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/launcher/driver"
)

// fakeEngineSocket is a Docker engine at a unix socket that answers what programming the jobs network
// asks and keeps the firewall script it is given.
func fakeEngineSocket(t *testing.T, securityOptions ...string) (socket string, script func() string) {
	t.Helper()
	var mu sync.Mutex
	written := ""
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/info"):
			_, _ = io.WriteString(w, `{"SecurityOptions":["`+strings.Join(securityOptions, `","`)+`"]}`)
		case strings.HasSuffix(r.URL.Path, "/version"):
			_, _ = io.WriteString(w, `{}`)
		case strings.HasSuffix(r.URL.Path, "/networks/jobs"):
			_, _ = io.WriteString(w, `{"Name":"jobs","IPAM":{"Config":[{"Subnet":"172.30.0.0/16","Gateway":"172.30.0.1"}]}}`)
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
	socket = filepath.Join(t.TempDir(), "e.sock")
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

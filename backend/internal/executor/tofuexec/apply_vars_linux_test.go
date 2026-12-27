// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/zclconf/go-cty/cty"
)

func TestGuardedApplyVariables(t *testing.T) {
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"apply", "apply-destroy"} {
		for _, tc := range applyVariableCases() {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				writeTree(t, dir, tc.files)
				p := &linuxMutation{
					dir: dir, plan: filepath.Join(dir, "plan"),
					supervisor: &LinuxSupervisor{config: LinuxSupervisorConfig{Signer: signer}},
					proof:      runnercontract.MutationPreparation{RunType: phase},
					uid:        uint32(os.Getuid()), gid: uint32(os.Getgid()), //nolint:gosec // G115: Linux IDs fit in 32 bits
				}
				if err := p.prepareConfig(dir); err != nil {
					t.Fatal(err)
				}
				if err := p.signPreparation(); err != nil {
					t.Fatal(err)
				}
				proof, ok := p.AdmissionRequest().Verify(pub)
				var names []string
				receipt := runnercontract.MutationAdmissionReceipt{}
				if tc.want != cty.NilVal {
					names = []string{"missing", "token"}
					receipt.Variables = map[string]string{"token": "current"}
					if tc.name == "JSON" {
						receipt.Variables["token"] = "[42]"
						receipt.VariablesHCL = []string{"token"}
					}
				} else if tc.name == "missing only" {
					names = []string{"missing"}
				}
				if !ok || !slices.Equal(proof.EphemeralVariables, names) {
					t.Fatalf("signed names = %v, want %v", proof.EphemeralVariables, names)
				}
				secrets, err := executor.NewSecretDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := secrets.Shred(); err != nil {
						t.Error(err)
					}
				})
				args, err := p.applyArguments(secrets, receipt)
				if err != nil {
					t.Fatal(err)
				}
				if args[1] != "-json" {
					t.Fatalf("guarded arguments = %q", args)
				}
				args = slices.Delete(args, 1, 2)
				var content []byte
				if len(args) == 5 {
					path := strings.TrimPrefix(args[3], "-var-file=")
					if filepath.Dir(path) != secrets.Dir() {
						t.Fatal("variable file outside secret directory")
					}
					content, err = os.ReadFile(path) //nolint:gosec // G304: the path is checked above
					if err != nil {
						t.Fatal(err)
					}
				}
				checkApplyVars(t, args, string(content), tc.want, secrets.Dir())
			})
		}
	}
}

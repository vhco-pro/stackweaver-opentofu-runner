// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package tofuexec

import (
	"context"
	"errors"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/executor/retention"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

func TestLinuxSupervisorChecksHandoutEngineVersion(t *testing.T) {
	const configured = "1.9.2"
	s := &LinuxSupervisor{config: LinuxSupervisorConfig{EngineVersion: configured}}
	// The intentionally unqualified executable stops Prepare at Ready once it accepts the handout.
	qualificationErr := s.Ready().Error()
	for _, version := range []string{configured, "1.9.4"} {
		t.Run(version, func(t *testing.T) {
			artifacts := &runnercontract.TofuArtifacts{
				TofuVersion: version,
				StateInput:  &runnercontract.PlanStateDescriptor{},
				Plan:        &runnercontract.PlanDescriptor{},
				MutationClaim: &runnercontract.MutationClaim{
					Driver: runnercontract.DriverInProcess,
					PublicationProfile: runnercontract.PublicationProfile{
						Name: runnercontract.PublicationStandard, Qualification: "test",
					},
				},
			}
			fetch := func(context.Context, runnercontract.BlobRef, string, string, int64) error {
				t.Fatal("the test supervisor must stop before fetching artifacts")
				return nil
			}
			_, err := s.Prepare(t.Context(), Job{ID: "run-version", RunType: "apply"}, artifacts, fetch)
			if version == configured {
				if err == nil || err.Error() != qualificationErr {
					t.Errorf("matching version reached %v, want the executable qualification check", err)
				}
			} else if !errors.Is(err, retention.ErrScopeUnavailable) {
				t.Errorf("different version reached %v, want a refusal before qualification", err)
			}
		})
	}
}

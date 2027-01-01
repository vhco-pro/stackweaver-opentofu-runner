// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package tofuexec

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// FetchMutationArtifact streams an authenticated input into supervisor-owned
// storage. Only the trusted supervisor receives this Go callback.
type FetchMutationArtifact func(ctx context.Context, ref runnercontract.BlobRef, validator, destination string, maxBytes int64) error

// MutationSupervisor owns preparation, retention and the one-shot engine process.
// The isolated engine and its descendants receive neither the reporter nor the fetch callback.
type MutationSupervisor interface {
	Prepare(context.Context, Job, *runnercontract.TofuArtifacts, FetchMutationArtifact) (PreparedMutation, error)
}

// PreparedMutation holds an independently verified, fully reserved scope.
// Execute consumes its start permission once and rechecks the prepared inputs
// and kernel-enforced process boundary immediately before spawning the engine.
type PreparedMutation interface {
	AdmissionRequest() runnercontract.MutationAdmissionRequest
	Execute(context.Context, runnercontract.MutationAdmissionReceipt) (Result, *RetainedMutationState)
}

// RetainedMutationState is returned to the trusted reporter. The supervisor
// keeps its durable copy until settlement authorizes disposal.
type RetainedMutationState struct {
	Bytes      []byte
	Checkpoint runnercontract.SignedStateCheckpoint
}

func runPreparedMutation(ctx context.Context, client *executor.Client, job Job, artifacts *runnercontract.TofuArtifacts, supervisor MutationSupervisor) Result {
	fail := func(err error) Result { return Result{Status: "failed", ExitCode: 1, Err: err} }
	claim, plan, state := artifacts.MutationClaim, artifacts.Plan, artifacts.StateInput
	if supervisor == nil || claim == nil || plan == nil || state == nil || plan.StateInput == nil ||
		claim.RunID != job.ID || claim.RunType != job.RunType || *state != *plan.StateInput || !claim.PublicationProfile.Valid() ||
		len(artifacts.EnvironmentVars) > 0 || len(artifacts.Variables) > 0 || artifacts.VCS != nil ||
		!runnercontract.ValidGeneratedTFCEnvironment(artifacts.GeneratedTFCEnvironment) {
		return fail(errors.New("guarded execution requires matching credential-free preparation inputs"))
	}
	prepared, err := supervisor.Prepare(ctx, job, artifacts, client.DownloadVerified)
	if err != nil {
		return fail(err)
	}
	if prepared == nil {
		return fail(errors.New("the supervisor did not reserve a recovery scope"))
	}
	if closer, ok := prepared.(interface{ Close() }); ok {
		defer closer.Close()
	}
	request := prepared.AdmissionRequest()
	var proof runnercontract.MutationPreparation
	if err := json.Unmarshal(request.Preparation, &proof); err != nil || proof.RunID != job.ID || proof.Attempt != claim.Attempt ||
		proof.RunType != job.RunType || proof.PlanSHA256 != plan.SHA256 || proof.InvocationSHA256 != plan.InvocationSHA256 ||
		proof.State != *state || proof.ExecutionDeadline.After(claim.ExecutionDeadline) || proof.ReportDeadline.After(claim.ReportDeadline) ||
		proof.PublicationProfile != claim.PublicationProfile.Name || proof.PublicationQualification != claim.PublicationProfile.Qualification {
		return fail(errors.New("the supervisor prepared a different mutation"))
	}
	receipt, err := client.AdmitMutation(ctx, job.ID, request)
	if err != nil {
		return fail(err)
	}
	if (proof.HoldID != "" && receipt.HoldID != proof.HoldID) ||
		!receipt.ExecutionDeadline.Equal(proof.ExecutionDeadline) || !receipt.ReportDeadline.Equal(proof.ReportDeadline) {
		return fail(errors.New("mutation admission changed the prepared deadlines"))
	}
	for name := range receipt.Variables {
		if !slices.Contains(proof.EphemeralVariables, name) {
			return fail(errors.New("mutation admission returned an unrequested variable"))
		}
	}
	if job.mask != nil {
		maskSensitiveValues(job.mask, receipt.SensitiveValues)
	}
	runCtx, cancel := context.WithDeadline(ctx, receipt.ExecutionDeadline)
	defer cancel()
	if err := runCtx.Err(); err != nil {
		return fail(err)
	}
	result, retained := prepared.Execute(runCtx, receipt)
	// Send the public log after state publication and reserve time for completion.
	defer func() {
		opening := client.ApplyLogHeader("")
		if result.warning != "" {
			opening += job.mask.Text(vaultWarningLine(result.warning))
		}
		logCtx, finishLog := context.WithTimeout(context.WithoutCancel(ctx), min(10*time.Second, time.Until(receipt.ReportDeadline)/2))
		defer finishLog()
		if err := client.Output(logCtx, job.ID, runnercontract.JobOutputRequest{Stream: "apply", Output: opening}); err != nil {
			logger.Warnf("sending guarded apply output: %v", err)
		}
	}()
	if len(result.privateDiagnostics) != 0 || result.mutationProgress != nil {
		reportCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), receipt.ReportDeadline)
		if len(result.privateDiagnostics) != 0 {
			_ = client.Output(reportCtx, job.ID, runnercontract.JobOutputRequest{Stream: "apply", PrivateDiagnostics: result.privateDiagnostics})
		}
		if result.mutationProgress != nil {
			_ = client.Output(reportCtx, job.ID, runnercontract.JobOutputRequest{Stream: "apply", MutationProgress: result.mutationProgress})
		}
		cancel()
	}
	if retained != nil {
		reportCtx, finishReport := context.WithDeadline(context.WithoutCancel(ctx), receipt.ReportDeadline)
		defer finishReport()
		if err := client.UploadCheckpointedState(reportCtx, job.ID, retained.Bytes, retained.Checkpoint); err != nil {
			if result.Status != "canceled" {
				result.Status, result.ExitCode = "failed", 1
				result.Err = errors.Join(result.Err, err)
			}
		}
	} else if result.Status == "completed" {
		result.Status, result.ExitCode = "failed", 1
		result.Err = errors.New("the supervisor has no verified terminal state checkpoint")
	}
	return result
}

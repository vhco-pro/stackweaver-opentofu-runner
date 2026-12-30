// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// GitCredential asks the API for the credential that serves one repository fetch of tofu init. ok is
// false when the API answers no-grant or window-closed; answer then carries the reason. The answer
// on ok holds a secret: the caller hands it to Git and never logs it.
func (c *Client) GitCredential(ctx context.Context, jobID string, req runnercontract.GitCredentialRequest) (answer runnercontract.GitCredentialAnswer, ok bool, err error) {
	body, err := c.postJSON(ctx, writeRequest, jobPath(jobID, "/git-credential"), req)
	if err != nil {
		var se *StatusError
		if errors.As(err, &se) && (se.Code == http.StatusNotFound || se.Code == http.StatusConflict) {
			if jerr := json.Unmarshal([]byte(se.Body), &answer); jerr == nil && answer.Reason != "" {
				return answer, false, nil
			}
		}
		return runnercontract.GitCredentialAnswer{}, false, fmt.Errorf("asking for a git credential: %w", err)
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return runnercontract.GitCredentialAnswer{}, false, errors.New("decoding the git credential answer")
	}
	return answer, true, nil
}

// CloseGitCredentialWindow tells the API that tofu init has returned: the job attempt gets no
// further git credential.
func (c *Client) CloseGitCredentialWindow(ctx context.Context, jobID string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := c.newRequest(reqCtx, http.MethodDelete, jobPath(jobID, "/git-credential"), "", nil)
	if err != nil {
		return err
	}
	if _, _, err := c.do(req, writeRequest); err != nil {
		return fmt.Errorf("closing the git credential window: %w", err)
	}
	return nil
}

// UploadPlanModules stages the archive of the modules the plan phase installed (#1384).
func (c *Client) UploadPlanModules(ctx context.Context, jobID string, archive []byte) error {
	_, err := c.send(ctx, artifactUploadRequest, http.MethodPost, jobPath(jobID, "/plan-modules"), "application/octet-stream", archive, nil)
	return err
}

// UploadBoundPlanWithModules is UploadBoundPlan naming the staged modules archive's digest, which
// finalizes with the plan.
func (c *Client) UploadBoundPlanWithModules(ctx context.Context, jobID string, plan []byte, invocationSHA256, engineSHA256, modulesSHA256 string) error {
	header := http.Header{}
	if invocationSHA256 != "" {
		header.Set(runnercontract.PlanInvocationHeader, invocationSHA256)
		header.Set(runnercontract.PlanEngineHeader, engineSHA256)
	}
	if modulesSHA256 != "" {
		header.Set(runnercontract.PlanModulesHeader, modulesSHA256)
	}
	_, err := c.send(ctx, artifactUploadRequest, http.MethodPost, jobPath(jobID, "/plan"), "application/octet-stream", plan, header)
	return err
}

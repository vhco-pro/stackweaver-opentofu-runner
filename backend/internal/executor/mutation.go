// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// MutationArtifacts obtains inputs for a guarded attempt's preparation.
func (c *Client) MutationArtifacts(ctx context.Context, jobID string, out *runnercontract.TofuArtifacts) error {
	header := make(http.Header)
	header.Set(runnercontract.MutationPreparationHeader, "1")
	return c.artifacts(ctx, jobID, out, func() int { return out.ContractVersion }, header)
}

// AdmitMutation makes one first-start request. A transport failure leaves the
// authorization uncertain, so this call never restarts it automatically.
func (c *Client) AdmitMutation(ctx context.Context, jobID string, request runnercontract.MutationAdmissionRequest) (runnercontract.MutationAdmissionReceipt, error) {
	var receipt runnercontract.MutationAdmissionReceipt
	body, err := json.Marshal(request)
	if err != nil {
		return receipt, err
	}
	if len(body) > runnercontract.MaxMutationAdmissionBodyBytes {
		return receipt, errors.New("mutation preparation exceeds the admission limit")
	}
	requestCtx, cancel := context.WithTimeout(ctx, controlRequestTimeout)
	defer cancel()
	req, err := c.newRequest(requestCtx, http.MethodPost, jobPath(jobID, "/admit-mutation"), "application/json", bytes.NewReader(body))
	if err != nil {
		return receipt, err
	}
	req.GetBody = nil
	client := *c.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req) //nolint:gosec // G704: the runner API URL is configured by the operator
	if err != nil {
		return receipt, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		status := &StatusError{Code: resp.StatusCode}
		if resp.StatusCode == http.StatusConflict {
			if body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10)); err == nil {
				status.ErrorCode, status.Detail = runnercontract.DecodeError(body)
			}
		}
		return receipt, status
	}
	decoder := json.NewDecoder(resp.Body)
	var response runnercontract.MutationAdmissionResponse
	if err := decoder.Decode(&response); err != nil {
		return runnercontract.MutationAdmissionReceipt{}, errors.New("invalid mutation admission receipt")
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return runnercontract.MutationAdmissionReceipt{}, errors.New("invalid mutation admission receipt")
	}
	receipt = response.Meta
	id, err := uuid.Parse(receipt.HoldID)
	digest := sha256.Sum256(request.Preparation)
	if err != nil || id == uuid.Nil || receipt.PreparationSHA256 != hex.EncodeToString(digest[:]) ||
		!receipt.ExecutionDeadline.After(time.Now()) || receipt.ReportDeadline.Before(receipt.ExecutionDeadline) {
		return runnercontract.MutationAdmissionReceipt{}, errors.New("mutation admission receipt does not authorize this preparation")
	}
	return receipt, nil
}

// UploadCheckpointedState reports the original terminal snapshot and confirms
// the server's receipt against the exact bytes that were sent.
func (c *Client) UploadCheckpointedState(ctx context.Context, jobID string, state []byte, checkpoint runnercontract.SignedStateCheckpoint) error {
	value, err := checkpoint.HeaderValue()
	if err != nil {
		return err
	}
	headers := make(http.Header)
	headers.Set(runnercontract.StateCheckpointHeader, value)
	raw, err := c.send(ctx, checkpointRequest, http.MethodPost, jobPath(jobID, "/state"), "application/octet-stream", state, headers)
	if err != nil {
		return err
	}
	var response struct {
		Meta runnercontract.StatePublicationReceipt `json:"meta"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return errors.New("invalid bound state receipt")
	}
	receipt := response.Meta
	digest := sha256.Sum256(state)
	id, err := uuid.Parse(receipt.PublicationID)
	if err != nil || id == uuid.Nil || receipt.VersionID == "" || receipt.Version <= 0 ||
		receipt.SizeBytes != int64(len(state)) || receipt.SHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("the state receipt does not match the retained snapshot")
	}
	return nil
}

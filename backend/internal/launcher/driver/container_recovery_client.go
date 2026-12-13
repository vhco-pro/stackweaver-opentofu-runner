// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

type containerRecoveryClient struct {
	http *http.Client
}

func NewContainerRecoveryClient(socket string, supervisorUID uint32) (ContainerRecovery, error) {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, ErrContainerRecoveryUnavailable
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, "unix", socket)
			if err != nil {
				return nil, err
			}
			if err := verifyRecoveryControllerPeer(conn, supervisorUID); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	return &containerRecoveryClient{http: &http.Client{
		Transport: transport, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *containerRecoveryClient) call(ctx context.Context, endpoint string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://recovery-controller.invalid"+endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	reply, err := c.http.Do(request) //nolint:gosec // the only connection is the authenticated installation Unix socket
	if err != nil {
		return err
	}
	defer func() { _ = reply.Body.Close() }()
	if reply.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrContainerRecoveryUnavailable, reply.StatusCode)
	}
	if out == nil {
		return nil
	}
	decoder := json.NewDecoder(io.LimitReader(reply.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrContainerRecoveryUnavailable
	}
	return nil
}

type containerRecoveryPlacementRequest struct {
	AllocationID string `json:"allocation_id,omitempty"`
	ContainerID  string `json:"container_id,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	Attempt      int    `json:"attempt,omitempty"`
	HoldID       string `json:"hold_id,omitempty"`
}

func (c *containerRecoveryClient) Reserve(ctx context.Context, req ContainerRecoveryRequest) (ContainerRecoverySlot, error) {
	var slot ContainerRecoverySlot
	err := c.call(ctx, "/reserve", req, &slot)
	return slot, err
}

func (c *containerRecoveryClient) Attach(ctx context.Context, allocation, container string, attempt int) error {
	return c.call(ctx, "/attach", containerRecoveryPlacementRequest{AllocationID: allocation, ContainerID: container, Attempt: attempt}, nil)
}

func (c *containerRecoveryClient) Placement(ctx context.Context, jobID string, attempt int, p Placement) (runnercontract.MutationPlacement, error) {
	var original runnercontract.MutationPlacement
	err := c.call(ctx, "/placement", containerRecoveryPlacementRequest{
		AllocationID: p.Labels[LabelRecoveryPlacement], ContainerID: p.ID, RunID: jobID, Attempt: attempt,
	}, &original)
	return original, err
}

func (c *containerRecoveryClient) Isolation(ctx context.Context, p Placement, holdID string) (runnercontract.MutationIsolationRequest, error) {
	var proof runnercontract.MutationIsolationRequest
	err := c.call(ctx, "/isolation", containerRecoveryPlacementRequest{
		AllocationID: p.Labels[LabelRecoveryPlacement], ContainerID: p.ID, HoldID: holdID,
	}, &proof)
	return proof, err
}

func (c *containerRecoveryClient) CanRemove(ctx context.Context, p Placement) error {
	return c.call(ctx, "/remove", containerRecoveryPlacementRequest{
		AllocationID: p.Labels[LabelRecoveryPlacement], ContainerID: p.ID,
	}, nil)
}

// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package retention

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

const CatalogReservationDomain = "stackweaver/recovery-catalog/reservation/v1\x00"

type CatalogReservation struct {
	SignerID  string `json:"signer_id"`
	Record    []byte `json:"record"`
	Signature []byte `json:"signature"`
}

const CatalogSnapshotDomain = "stackweaver/recovery-catalog/snapshot/v1\x00"

type CatalogSnapshot struct {
	ReservationID uuid.UUID `json:"reservation_id"`
	Snapshot      Snapshot  `json:"snapshot"`
}

type CatalogReceipt struct {
	ReservationID uuid.UUID `json:"reservation_id"`
	RecordSHA256  string    `json:"record_sha256"`
}

// HTTPSCatalog acknowledges a signed reservation on a separate operator
// endpoint before the API receives the first-start request.
type HTTPSCatalog struct {
	url    string
	client *http.Client
	signer string
	key    ed25519.PrivateKey
}

func NewHTTPSCatalog(endpoint, signer string, key ed25519.PrivateKey, transport http.RoundTripper) (*HTTPSCatalog, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		signer == "" || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid protected recovery catalogue endpoint or signer")
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &HTTPSCatalog{url: u.String(), client: client, signer: signer, key: bytes.Clone(key)}, nil
}

func (c *HTTPSCatalog) AcknowledgeReservation(ctx context.Context, res Reservation) error {
	data, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return c.post(ctx, c.url, CatalogReservationDomain, data, res.ID)
}

func (c *HTTPSCatalog) AcknowledgeSnapshot(ctx context.Context, res Reservation, snapshot Snapshot) error {
	data, err := json.Marshal(CatalogSnapshot{ReservationID: res.ID, Snapshot: snapshot})
	if err != nil {
		return err
	}
	base, ok := strings.CutSuffix(c.url, "/reservations")
	if !ok {
		return errors.New("the configured recovery catalogue path does not support snapshot metadata")
	}
	return c.post(ctx, base+"/snapshots", CatalogSnapshotDomain, data, res.ID)
}

func (c *HTTPSCatalog) post(ctx context.Context, endpoint, domain string, data []byte, reservationID uuid.UUID) error {
	digest := sha256.Sum256(data)
	envelope, err := json.Marshal(CatalogReservation{
		SignerID: c.signer, Record: data, Signature: ed25519.Sign(c.key, append([]byte(domain), data...)),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(envelope)) //nolint:gosec // the installation sets the verified HTTPS catalogue URL
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	reply, err := c.client.Do(req) //nolint:gosec // the installation sets the verified HTTPS catalogue URL
	if err != nil {
		return err
	}
	defer func() { _ = reply.Body.Close() }()
	if reply.StatusCode != http.StatusOK && reply.StatusCode != http.StatusCreated {
		return fmt.Errorf("recovery catalogue rejected the reservation: HTTP %d", reply.StatusCode)
	}
	var receipt CatalogReceipt
	if err := json.NewDecoder(io.LimitReader(reply.Body, 4<<10)).Decode(&receipt); err != nil {
		return err
	}
	if receipt.ReservationID != reservationID || receipt.RecordSHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("recovery catalogue acknowledged a different reservation")
	}
	return nil
}

// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package driver

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/settings"
)

const imagePullNoticeDelay = 30 * time.Second

// imagePullError keeps the engine's detail for the launcher and has a separate public message.
type imagePullError struct {
	public models.ImagePull
	cause  error
}

func (e *imagePullError) Error() string                    { return e.cause.Error() }
func (e *imagePullError) Unwrap() error                    { return e.cause }
func (e *imagePullError) ImagePullError() models.ImagePull { return e.public }

// reportedImage is image as a pull report names it: empty when the API would refuse the report for the
// name, which the container engine may accept all the same (placement.ValidImagePull).
func reportedImage(image string) string {
	if len(image) > 1024 || !settings.ValidImageReference(image) {
		return ""
	}
	return image
}

func imagePullReason(image string, err error) models.ImagePull {
	detail := strings.ToLower(err.Error())
	var apiErr *APIError
	code := 0
	if errors.As(err, &apiErr) {
		code = apiErr.Code
	}
	reason := "pull failed"
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden ||
		strings.Contains(detail, "unauthorized") || strings.Contains(detail, "forbidden") ||
		strings.Contains(detail, "access denied") || strings.Contains(detail, "requested access to the resource is denied") ||
		strings.Contains(detail, "authentication required") ||
		strings.Contains(detail, "no basic auth") || strings.Contains(detail, "insufficient_scope") ||
		strings.Contains(detail, "401 ") || strings.Contains(detail, "403 "):
		reason = "access refused"
	case code == http.StatusNotFound || strings.Contains(detail, "manifest unknown") ||
		strings.Contains(detail, "name unknown") || strings.Contains(detail, "not found") ||
		strings.Contains(detail, "does not exist") || strings.Contains(detail, "404 "):
		reason = "not found"
	case isTransportPullError(err) || strings.Contains(detail, "context deadline exceeded"):
		reason = "registry not reachable"
	}
	return models.ImagePull{Image: reportedImage(image), Reason: reason}
}

// pullObservation shares the last specific reason between the two pod status readers.
type pullObservation struct {
	mu   sync.Mutex
	last models.ImagePull
}

func (o *pullObservation) observe(current models.ImagePull) models.ImagePull {
	if o == nil || current.Reason == "" {
		return current
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.last.Image == current.Image && o.last.Reason != "" &&
		(current.Reason == "pull failed" || current.Reason == "image not ready") {
		return o.last
	}
	if current.Reason != "image not ready" {
		o.last = current
	}
	return current
}

func pullingImageError(image string, err error) error {
	return &imagePullError{
		public: imagePullReason(image, err),
		cause:  fmt.Errorf("pulling the job image %s: %w", image, err),
	}
}

// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/michielvha/stackweaver/core/runnercontract"
)

// ErrSubmoduleRefused is the API's answer for a repository that the captured repository's connection
// may not be used to read, or cannot.
var ErrSubmoduleRefused = errors.New("the API refused a token for the submodule's repository")

// SubmoduleToken asks the API for the token that reads one submodule's repository (#1628, D3). The
// answer holds a secret: the caller hands it to Git and never logs it.
func (c *Client) SubmoduleToken(ctx context.Context, workItemID, host, repository string) (runnercontract.SubmoduleToken, error) {
	body, err := c.postJSON(ctx, writeRequest, "/api/v2/runner/work-items/"+url.PathEscape(workItemID)+"/submodule-tokens",
		runnercontract.SubmoduleTokenRequest{Host: host, Repository: repository})
	if err != nil {
		var se *StatusError
		if errors.As(err, &se) && se.Code == http.StatusForbidden && se.ErrorCode == runnercontract.ErrorCodeSubmoduleRefused {
			return runnercontract.SubmoduleToken{}, ErrSubmoduleRefused
		}
		return runnercontract.SubmoduleToken{}, fmt.Errorf("asking for a submodule's token: %w", err)
	}
	var answer runnercontract.SubmoduleToken
	if err := json.Unmarshal(body, &answer); err != nil || answer.Token == "" {
		return runnercontract.SubmoduleToken{}, errors.New("the answer to a submodule's token request holds no token")
	}
	return answer, nil
}

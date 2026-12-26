// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansibleexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/backend/internal/executor/outputmask"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

// artifactsFileVar names, for the output callback, the file it writes what the play published into.
const artifactsFileVar = "STACKWEAVER_ARTIFACTS_FILE"

// artifactsEvent names the line with which the output callback tells the executor what became of a
// publication. It comes from a play that published something, and is no part of the job's output.
const artifactsEvent = "stackweaver_artifacts"

// What the callback did with a publication, the result in that line.
const (
	artifactsStored   = "stored"    // written to the file
	artifactsTooLarge = "too-large" // over MaxArtifactsFileBytes, and not written
)

// artifactsResult is the callback's result when line is the one it tells the executor.
func artifactsResult(line string) (result string, told bool) {
	if !strings.HasPrefix(line, "{") || len(line) > 1<<10 || !strings.Contains(line, artifactsEvent) {
		return "", false
	}
	var said struct {
		Event  string `json:"_event"`
		Result string `json:"result"`
	}
	if json.Unmarshal([]byte(line), &said) != nil || said.Event != artifactsEvent {
		return "", false
	}
	return said.Result, true
}

// collectArtifacts is what the play published, given the callback's result, "" when it told none: the play
// published nothing, or the end of its output was lost, and then a regular file is there. When the
// publication is not kept, dropped is its size or runnercontract.ArtifactsSizeUnknown. The play runs as the
// same user and can put anything in the file's place, so nothing but a regular file is read, and no more of
// it than a publication can take. A publication that holds a secret mask was given is marked as not to be
// logged, as if the play had done so. A member with such a secret in a name, which is stored as it is, is
// left out, and dropped is then runnercontract.ArtifactsSecretName beside the others.
func collectArtifacts(path, result string, mask *outputmask.Mask) (artifacts json.RawMessage, dropped int) {
	switch result {
	case "":
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			return nil, 0
		}
	case artifactsStored:
	case artifactsTooLarge:
		return nil, runnercontract.MaxArtifactsFileBytes + 1
	default:
		logger.Warnf("The output callback could not store what the play published")
		return nil, runnercontract.ArtifactsSizeUnknown
	}
	file, err := openPublished(path)
	if err != nil {
		logger.Warnf("Reading what the play published: %v", err)
		return nil, runnercontract.ArtifactsSizeUnknown
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		logger.Warnf("What the play published is in no regular file (%v)", err)
		return nil, runnercontract.ArtifactsSizeUnknown
	}
	size := max(int(info.Size()), runnercontract.ArtifactsSizeUnknown)
	if size > runnercontract.MaxArtifactsFileBytes {
		return nil, runnercontract.MaxArtifactsFileBytes + 1
	}
	raw, err := io.ReadAll(io.LimitReader(file, runnercontract.MaxArtifactsFileBytes))
	if err != nil {
		logger.Warnf("Reading what the play published: %v", err)
		return nil, size
	}
	secretName := false
	if artifacts, err = runnercontract.JobArtifacts(raw); err == nil {
		artifacts, secretName, err = withoutSecrets(artifacts, mask)
	}
	if err != nil {
		logger.Warnf("What the play published is not kept: %v", err)
		return nil, size
	}
	if secretName {
		logger.Warnf("Part of what the play published is not kept: a name in it holds a secret of the job")
		dropped = runnercontract.ArtifactsSecretName
	}
	return artifacts, dropped
}

// withoutSecrets returns artifacts, nil when nothing is left of them, without the members that have a secret
// mask was given in a name, at any depth, and whether there were any. The marker is Stackweaver's and no data
// of the play, so it is taken out whatever the play set it to. A plain true is put back when the play set it to
// anything but a plain no, or when the others hold such a secret.
func withoutSecrets(artifacts json.RawMessage, mask *outputmask.Mask) (kept json.RawMessage, secretName bool, err error) {
	var written models.JobArtifacts
	if err := json.Unmarshal(artifacts, &written); err != nil {
		return nil, false, fmt.Errorf("decoding the artifacts: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(artifacts))
	decoder.UseNumber()
	var published map[string]any
	if err := decoder.Decode(&published); err != nil {
		return nil, false, fmt.Errorf("decoding the artifacts: %w", err)
	}
	hidden := written.Hidden()
	delete(published, models.ArtifactsNoLog)
	for name, value := range published {
		inValue, inName := mask.Holds(map[string]any{name: value})
		if inName {
			delete(published, name)
			secretName = true
			continue
		}
		hidden = hidden || inValue
	}
	if len(published) == 0 && (secretName || !hidden) {
		return nil, secretName, nil
	}
	if hidden {
		published[models.ArtifactsNoLog] = true
	}
	encoded, err := runnercontract.EncodeArtifact(published)
	if err != nil {
		return nil, false, err
	}
	kept, err = runnercontract.JobArtifacts(encoded) // the marker counts toward the size
	return kept, secretName, err
}

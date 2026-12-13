// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

//go:build linux

package retention

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/michielvha/stackweaver/core/runnercontract"
)

type fixtureVolume struct {
	backing Backing
}

func (v *fixtureVolume) Verify(context.Context, string) (Backing, error) {
	return v.backing, nil
}

type fixtureCatalog struct {
	reservation Reservation
	fail        bool
}

func (c *fixtureCatalog) AcknowledgeReservation(_ context.Context, res Reservation) error {
	if c.fail {
		return errors.New("catalogue acknowledgement unavailable")
	}
	c.reservation = res
	return nil
}

func fixturePlacement() Placement {
	return Placement{
		HoldID: uuid.New(), WorkspaceID: "ws-fixture", RunID: "run-fixture",
		OrganizationID: uuid.New(), PoolID: uuid.New(), LauncherID: uuid.New(),
		Original: runnercontract.MutationPlacement{
			Attempt: 2, Driver: "inprocess", PlacementID: "root-scope",
			RuntimeIdentity: `{"boot_id":"test-boot","scope_id":"root-scope"}`,
		},
	}
}

func TestRetainedSnapshotSurvivesReopen(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "vault-")
	if err != nil {
		t.Fatal(err)
	}
	volume := &fixtureVolume{backing: Backing{Handle: "luks2:synthetic", KeyID: "fixture-recovery-key"}}
	catalogue := &fixtureCatalog{}
	budget := Budget{Scopes: 1, Bytes: 5 * MaxSnapshotBytes}
	store, err := Open(dir, volume, catalogue, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	placement := fixturePlacement()
	res, err := store.Reserve(t.Context(), placement, "recovery-fixture")
	if err != nil || catalogue.reservation != res {
		t.Fatalf("reserve retained scope: %v", err)
	}
	if got, err := store.Reserve(t.Context(), placement, "recovery-fixture"); err != nil || got != res {
		t.Fatalf("reserve the same scope again: %v, %v", got, err)
	}
	if _, err := store.Reserve(t.Context(), fixturePlacement(), "recovery-fixture"); !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("extra scope beyond installed reservation capacity: %v", err)
	}
	snapshot, err := store.Capture(t.Context(), res, Normal, strings.NewReader("exact synthetic tfstate bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if repeated, err := store.Capture(t.Context(), res, Normal, strings.NewReader("exact synthetic tfstate bytes")); err != nil || repeated != snapshot {
		t.Fatalf("capture repeat changed the receipt: %v, %v", repeated, err)
	}
	if _, err := store.Capture(t.Context(), res, Normal, strings.NewReader("replacement")); !errors.Is(err, ErrSnapshotConflict) {
		t.Fatalf("different bytes replaced the original: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	// A later supervisor opens the same retained device without a worker.
	reopened, err := Open(dir, volume, catalogue, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	got, err := reopened.Describe(t.Context(), catalogue.reservation, Normal)
	if err != nil || got != snapshot {
		t.Fatalf("retained receipt did not survive reopen: %v", err)
	}
	var restored bytes.Buffer
	if err := reopened.CopyVerified(t.Context(), catalogue.reservation, got, &restored); err != nil ||
		restored.String() != "exact synthetic tfstate bytes" {
		t.Fatalf("restore exact retained state: %v", err)
	}
	volume.backing.Handle = "luks2:replacement"
	if err := reopened.CopyVerified(t.Context(), res, got, io.Discard); !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("restored a different backing volume: %v", err)
	}
}

func TestUnacknowledgedOrIncompleteSnapshotCannotAuthorizeRecovery(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "vault-")
	if err != nil {
		t.Fatal(err)
	}
	volume := &fixtureVolume{backing: Backing{Handle: "luks2:synthetic", KeyID: "fixture-key"}}
	catalogue := &fixtureCatalog{fail: true}
	store, err := Open(dir, volume, catalogue, Budget{Scopes: 2, Bytes: 10 * MaxSnapshotBytes})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	pending := fixturePlacement()
	if _, err := store.Reserve(t.Context(), pending, "recovery-fixture"); err == nil {
		t.Fatal("admitted a reservation without external acknowledgement")
	}
	catalogue.fail = false
	previous, err := store.Reserve(t.Context(), pending, "recovery-fixture")
	if err != nil || previous.ID != pending.HoldID || previous != catalogue.reservation {
		t.Fatalf("retry of the original unacknowledged reservation: %v, %v", previous, err)
	}
	store.maximum = 8
	res, err := store.Reserve(t.Context(), fixturePlacement(), "recovery-fixture")
	if err != nil {
		t.Fatal(err)
	}
	if res.Slot == previous.Slot {
		t.Fatal("allocated the same physical slot to two scopes")
	}
	wrongSlot := res
	wrongSlot.Slot = previous.Slot
	if _, err := store.Capture(t.Context(), wrongSlot, EmergencyOutput, strings.NewReader("wrong allocation")); !errors.Is(err, ErrScopeUnavailable) {
		t.Fatalf("allowed capture through a mismatched slot: %v", err)
	}
	snapshot, err := store.Capture(t.Context(), res, EmergencyOutput, strings.NewReader("this frame exceeds the reserved limit"))
	if !errors.Is(err, ErrIncompleteSnapshot) || snapshot.Complete {
		t.Fatalf("accepted a truncated snapshot: %v, %v", snapshot, err)
	}
	if _, err := store.Describe(t.Context(), res, EmergencyOutput); !errors.Is(err, ErrIncompleteSnapshot) {
		t.Fatalf("incomplete snapshot returned a complete receipt: %v", err)
	}
	if _, err := os.Stat(dir + "/" + res.ID.String() + "/emergency-output.incomplete.json"); err != nil {
		t.Fatalf("capture failure left no durable incomplete record: %v", err)
	}
}

func TestEnclosingMountDeviceResolvesExactPath(t *testing.T) {
	mountInfo := "17 13 8:1 / / rw - ext4 /dev/sda1 rw\n" +
		"25 17 253:4 / /vault\\040with\\040space rw - ext4 /dev/dm-4 rw\n" +
		"27 17 253:5 / /vault rw - ext4 /dev/dm-5 rw\n"
	for path, want := range map[string]string{
		"/vault with space/scopes/1": "253:4",
		"/vault/attempt1":            "253:5",
		"/vault-replacement":         "8:1",
	} {
		if got, err := enclosingMountDevice(mountInfo, path); err != nil || got != want {
			t.Errorf("mount containing %s: %q, %v", path, got, err)
		}
	}
}

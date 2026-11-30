// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Deployment Theory.

package tpm2

import (
	"encoding/json"
	"os"
	"testing"
)

func TestSnapshotV7Migration(t *testing.T) {
	data, err := os.ReadFile("testdata/snapshot_v7.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatalf("unmarshal v7 fixture: %v", err)
	}
	if s.Version != 7 {
		t.Fatalf("fixture version = %d, want 7", s.Version)
	}

	tpm := New()
	if err := tpm.Restore(s); err != nil {
		t.Fatalf("restore v7 snapshot: %v", err)
	}
	// The v8-only management fields fall back to the New() defaults: nil PCR
	// allocation set, empty audited command set, zero algorithm set, nil PP set.
	if tpm.pcr.allocated != nil {
		t.Fatalf("allocated = %v, want nil (v7 default)", tpm.pcr.allocated)
	}
	if len(tpm.audit.commands) != 0 {
		t.Fatalf("audit.commands = %v, want empty", tpm.audit.commands)
	}
	if tpm.algorithmSet != 0 {
		t.Fatalf("algorithmSet = %d, want 0", tpm.algorithmSet)
	}
	if tpm.ppRequired != nil {
		t.Fatalf("ppRequired = %v, want nil", tpm.ppRequired)
	}
}

func TestSnapshotV8PersistsManagement(t *testing.T) {
	tpm := New()
	startup(t, tpm)
	tpm.pcr.allocated = []uint16{AlgSHA256}
	tpm.audit.commands = []uint32{CCStartAuthSession}
	tpm.algorithmSet = 0xCAFE
	tpm.ppRequired = map[uint32]bool{CCClear: true}

	data, err := json.Marshal(tpm.Snapshot())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back Snapshot
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Version != snapshotVersion {
		t.Fatalf("snapshot version = %d, want %d", back.Version, snapshotVersion)
	}

	restored := New()
	if err := restored.Restore(back); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if len(restored.pcr.allocated) != 1 || restored.pcr.allocated[0] != AlgSHA256 {
		t.Fatalf("allocated = %v, want [%d]", restored.pcr.allocated, AlgSHA256)
	}
	if len(restored.audit.commands) != 1 || restored.audit.commands[0] != CCStartAuthSession {
		t.Fatalf("audit.commands = %v, want [%d]", restored.audit.commands, CCStartAuthSession)
	}
	if restored.algorithmSet != 0xCAFE {
		t.Fatalf("algorithmSet = %d, want 0xCAFE", restored.algorithmSet)
	}
	if !restored.ppRequired[CCClear] {
		t.Fatal("ppRequired[CCClear] not restored")
	}
}

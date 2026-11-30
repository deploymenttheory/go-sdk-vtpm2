// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Deployment Theory.

package tpm2

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

// snapshotV102 is the v1.0.2 Snapshot struct, copied from the tag v1.0.2
// (git show v1.0.2:tpm2/snapshot.go). It models the "old reader": an agent
// still on v1.0.2 unmarshalling state written by a newer one.
type snapshotV102 struct {
	Version           int                 `json:"version"`
	Started           bool                `json:"started"`
	PCRUpdateCounter  uint32              `json:"pcrUpdateCounter"`
	PCRBanks          map[uint16][][]byte `json:"pcrBanks"`
	Hierarchies       *HierarchiesSnap    `json:"hierarchies,omitempty"`
	DA                *DASnap             `json:"da,omitempty"`
	PersistentObjects []ObjectSnap        `json:"persistentObjects,omitempty"`
	NVIndices         []NVIndexSnap       `json:"nvIndices,omitempty"`
	Clock             *ClockSnap          `json:"clock,omitempty"`
}

func TestSnapshotWriteVersionIs7(t *testing.T) {
	if got := New().Snapshot().Version; got != 7 {
		t.Fatalf("Snapshot().Version = %d, want 7 (additive optional fields must not bump it)", got)
	}
}

func TestSnapshotFreshOmitsManagementFields(t *testing.T) {
	data, err := json.Marshal(New().Snapshot())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{`"pcrAllocated"`, `"auditCommands"`, `"algorithmSet"`, `"ppRequired"`} {
		if bytes.Contains(data, []byte(key)) {
			t.Fatalf("fresh snapshot JSON contains %s; it must byte-match a v1.0.2 snapshot: %s", key, data)
		}
	}
}

func TestRestoreV8WithManagementFields(t *testing.T) {
	s := New().Snapshot()
	s.Version = 8
	s.PCRAllocated = []uint16{AlgSHA256}
	s.AuditCommands = []uint32{CCStartAuthSession}
	s.AlgorithmSet = 0xCAFE
	s.PPRequired = map[uint32]bool{CCClear: true}

	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back Snapshot
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	restored := New()
	if err := restored.Restore(back); err != nil {
		t.Fatalf("restore a v8 snapshot: %v", err)
	}
	assertManagementRestored(t, restored)
}

func TestRestoreV7WithManagementFields(t *testing.T) {
	s := New().Snapshot() // already stamped 7
	s.PCRAllocated = []uint16{AlgSHA256}
	s.AuditCommands = []uint32{CCStartAuthSession}
	s.AlgorithmSet = 0xCAFE
	s.PPRequired = map[uint32]bool{CCClear: true}

	restored := New()
	if err := restored.Restore(s); err != nil {
		t.Fatalf("restore a v7 snapshot carrying the management fields: %v", err)
	}
	assertManagementRestored(t, restored)
}

// buildStateSnapshot returns a snapshot of a TPM with every state region
// non-empty: extended PCRs, a persisted object, and a defined NV index.
func buildStateSnapshot(t *testing.T) Snapshot {
	t.Helper()
	tpm := New()
	startup(t, tpm)

	digest := bytes.Repeat([]byte{0xAB}, 32)
	var auth writer
	auth.u32(rsPWHandle)
	auth.u16(0)
	auth.u8(0)
	auth.u16(0)
	var ext writer
	ext.u32(0) // pcrHandle = PCR 0
	ext.u32(uint32(len(auth.bytes())))
	ext.raw(auth.bytes())
	ext.u32(1)
	ext.u16(AlgSHA256)
	ext.raw(digest)
	if _, rc, _ := parseResp(t, tpm.Execute(buildCmd(TPMSTSessions, CCPCRExtend, ext.bytes()))); rc != RCSuccess {
		t.Fatalf("PCR_Extend rc = 0x%x", rc)
	}

	h, _, _ := createPrimary(t, tpm, RHOwner, eccStorageTemplate())
	const persistent = 0x81000001
	if rc := evictControl(t, tpm, RHOwner, h, persistent); rc != RCSuccess {
		t.Fatalf("EvictControl rc = 0x%x", rc)
	}
	defineSpace(t, tpm, RHOwner, 0x01c40001, nvOrdinary, NVOwnerWrite|NVOwnerRead, 16, nil)
	return tpm.Snapshot()
}

// assertRestoreFailedUnchanged reports whether a Restore of a corrupted
// snapshot returned an error and left the TPM's state byte-for-byte identical
// to before the call.
// cloneSnapshot deep-copies via a JSON round-trip so mutations to the clone
// do not affect the original.
func cloneSnapshot(t *testing.T, s Snapshot) Snapshot {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("marshal snapshot for clone: %v", err)
	}
	var c Snapshot
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatalf("unmarshal snapshot clone: %v", err)
	}
	return c
}

func assertRestoreFailedUnchanged(t *testing.T, pristine, corrupted *Snapshot) {
	t.Helper()
	before := New()
	if err := before.Restore(*pristine); err != nil {
		t.Fatalf("restore the pristine snapshot: %v", err)
	}
	snapBefore := before.Snapshot()

	if err := before.Restore(*corrupted); err == nil {
		t.Fatal("Restore of a corrupted snapshot must fail")
	}
	snapAfter := before.Snapshot()
	b1, _ := json.Marshal(snapBefore)
	b2, _ := json.Marshal(snapAfter)
	if !bytes.Equal(b1, b2) {
		t.Fatal("a failed Restore changed the TPM state; the load is not atomic")
	}
}

// TestRestoreVersionOutOfRange: a version beyond SnapshotRestoreMaxVersion is
// rejected and changes nothing.
func TestRestoreVersionOutOfRange(t *testing.T) {
	orig := buildStateSnapshot(t)
	s := cloneSnapshot(t, orig)
	s.Version = SnapshotRestoreMaxVersion + 1
	assertRestoreFailedUnchanged(t, &orig, &s)
}

// TestRestoreBadPCRDigest: a truncated PCR digest is rejected and changes
// nothing.
func TestRestoreBadPCRDigest(t *testing.T) {
	orig := buildStateSnapshot(t)
	s := cloneSnapshot(t, orig)
	s.PCRBanks[AlgSHA256][0] = s.PCRBanks[AlgSHA256][0][:16] // 16 bytes, want hashSize(AlgSHA256)=32
	assertRestoreFailedUnchanged(t, &orig, &s)
}

// TestRestoreCorruptPersistentObject: an unparseable persistent object is
// rejected and changes nothing.
func TestRestoreCorruptPersistentObject(t *testing.T) {
	orig := buildStateSnapshot(t)
	s := cloneSnapshot(t, orig)
	for i := range s.PersistentObjects {
		s.PersistentObjects[i].Public = []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	}
	assertRestoreFailedUnchanged(t, &orig, &s)
}

// TestRestoreCorruptNVIndex: an unparseable NV index public area is rejected
// and changes nothing.
func TestRestoreCorruptNVIndex(t *testing.T) {
	orig := buildStateSnapshot(t)
	s := cloneSnapshot(t, orig)
	for i := range s.NVIndices {
		s.NVIndices[i].Public = []byte{0xff}
	}
	assertRestoreFailedUnchanged(t, &orig, &s)
}

func assertManagementRestored(t *testing.T, tpm *TPM) {
	t.Helper()
	if len(tpm.pcr.allocated) != 1 || tpm.pcr.allocated[0] != AlgSHA256 {
		t.Fatalf("allocated = %v, want [%d]", tpm.pcr.allocated, AlgSHA256)
	}
	if len(tpm.audit.commands) != 1 || tpm.audit.commands[0] != CCStartAuthSession {
		t.Fatalf("audit.commands = %v, want [%d]", tpm.audit.commands, CCStartAuthSession)
	}
	if tpm.algorithmSet != 0xCAFE {
		t.Fatalf("algorithmSet = %d, want 0xCAFE", tpm.algorithmSet)
	}
	if !tpm.ppRequired[CCClear] {
		t.Fatal("ppRequired[CCClear] not restored")
	}
}

// TestOldReaderLoadsNewSnapshot: a v1.0.2 agent (the old struct) unmarshalling
// state written by a newer one must succeed, see version 7, and get every field
// it knows; only the unknown additive fields are skipped.
func TestOldReaderLoadsNewSnapshot(t *testing.T) {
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
	var old snapshotV102
	if err := json.Unmarshal(data, &old); err != nil {
		t.Fatalf("old reader unmarshal: %v", err)
	}
	if old.Version != 7 {
		t.Fatalf("old reader version = %d, want 7", old.Version)
	}
	// The old fields must be intact.
	if old.PCRUpdateCounter != tpm.Snapshot().PCRUpdateCounter {
		t.Fatalf("pcrUpdateCounter = %d, want %d", old.PCRUpdateCounter, tpm.Snapshot().PCRUpdateCounter)
	}
	for alg, digests := range tpm.Snapshot().PCRBanks {
		oldDigests, ok := old.PCRBanks[alg]
		if !ok {
			t.Fatalf("old reader lost PCR bank %d", alg)
		}
		if len(oldDigests) != len(digests) {
			t.Fatalf("old reader PCR bank %d: %d digests, want %d", alg, len(oldDigests), len(digests))
		}
		for i := range digests {
			if !bytes.Equal(oldDigests[i], digests[i]) {
				t.Fatalf("old reader PCR bank %d digest %d differs", alg, i)
			}
		}
	}
	if old.Hierarchies == nil {
		t.Fatal("old reader lost the hierarchies")
	}
}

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
	if back.Version != SnapshotWriteVersion {
		t.Fatalf("snapshot version = %d, want %d", back.Version, SnapshotWriteVersion)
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

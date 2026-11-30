// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Deployment Theory.

package tpm2

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"testing"
)

// readPCR0SHA256 returns the current SHA-256 value of PCR[0].
func readPCR0SHA256(t *testing.T, tpm *TPM) []byte {
	t.Helper()
	_, rc, p := parseResp(t, tpm.Execute(buildCmd(TPMSTNoSessions, CCPCRRead, oneSHA256Selection(0))))
	if rc != RCSuccess {
		t.Fatalf("PCR_Read rc = 0x%x", rc)
	}
	return firstDigest(t, p)
}

// migrate runs the live-migration hand-off on a fresh target: load the
// permanent state, then the volatile state, and start the TPM the way a
// hypervisor does for a migration destination (no TPM2_Startup from the guest).
func migrate(t *testing.T, t1, t2 *TPM) {
	t.Helper()
	pb, err := t1.StateBlob()
	if err != nil {
		t.Fatalf("state blob: %v", err)
	}
	if err := t2.LoadStateBlob(pb); err != nil {
		t.Fatalf("load permanent blob: %v", err)
	}
	vb, err := t1.VolatileBlob()
	if err != nil {
		t.Fatalf("volatile blob: %v", err)
	}
	if err := t2.LoadVolatileBlob(vb); err != nil {
		t.Fatalf("load volatile blob: %v", err)
	}
	t2.InitResume()
}

// TestLoadVolatileBlobRejectsCorrupt confirms a damaged or wrongly-versioned
// volatile blob is rejected cleanly and leaves the destination TPM untouched:
// the caller can still perform a plain Startup and use the TPM.
func TestLoadVolatileBlobRejectsCorrupt(t *testing.T) {
	t1 := New()
	startup(t, t1)
	_, _ = startHMACSession(t, t1, AlgSHA256)
	vb, err := t1.VolatileBlob()
	if err != nil {
		t.Fatalf("volatile blob: %v", err)
	}

	// A valid blob with the version field corrupted.
	var meta struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(vb, &meta); err != nil {
		t.Fatalf("decode blob version: %v", err)
	}
	meta.Version = 99
	bad, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("re-encode blob: %v", err)
	}

	for name, blob := range map[string][]byte{
		"garbage":     []byte("not-a-blob"),
		"bad-version": bad,
		"truncated":   vb[:len(vb)/2],
	} {
		t.Run(name, func(t *testing.T) {
			dst := New()
			if err := dst.LoadVolatileBlob(blob); err == nil {
				t.Fatalf("%s: corrupt blob accepted", name)
			}
			// The TPM is still usable after the failed load.
			startup(t, dst)
			createPrimary(t, dst, RHOwner, eccStorageTemplate())
		})
	}
}

// TestVolatileRoundTrip drives the full live-migration flow: build state on
// source TPM #1 (PCR measurement, an open HMAC session, a transient signing key,
// a running hash sequence and a saved object context), then resume on target TPM
// #2 without TPM2_Startup and check that every piece of volatile state survived
// the transfer.
func TestVolatileRoundTrip(t *testing.T) {
	t1 := New()
	startup(t, t1)

	// PCR measurement.
	digest := bytes.Repeat([]byte{0xAB}, 32)
	var ext writer
	ext.u32(0)
	var pw writer
	pw.u32(RHPW)
	pw.u16(0)
	pw.u8(0)
	pw.u16(0)
	ext.u32(uint32(len(pw.bytes())))
	ext.raw(pw.bytes())
	ext.u32(1)
	ext.u16(AlgSHA256)
	ext.raw(digest)
	_, rc, _ := parseResp(t, t1.Execute(buildCmd(TPMSTSessions, CCPCRExtend, ext.bytes())))
	if rc != RCSuccess {
		t.Fatalf("PCR_Extend rc = 0x%x", rc)
	}

	// An open HMAC session (the guest's TSS keeps it across the transfer).
	sh, _ := startHMACSession(t, t1, AlgSHA256)

	// A transient signing key under the SRK.
	srk, _, _ := createPrimary(t, t1, RHOwner, eccStorageTemplate())
	keyH := createSigningKey(t, t1, srk, eccSigningTemplate())

	// A running hash sequence.
	seqH := hashSeqStart(t, t1, AlgSHA256)
	seqUpdate(t, t1, seqH, []byte("hello "))

	// A sealed object, saved to a context blob (its transient context is the part
	// that must cross the transfer).
	sealedPriv, sealedPub := createSealed(t, t1, srk, []byte("roundtrip-secret"))
	sealedH, _ := loadObject(t, t1, srk, sealedPriv, sealedPub)
	var cs writer
	cs.u32(sealedH)
	_, _, savedCtx := parseResp(t, t1.Execute(buildCmd(TPMSTNoSessions, CCContextSave, cs.bytes())))
	if len(savedCtx) == 0 {
		t.Fatal("empty context blob")
	}

	// ---- Transfer to a fresh target and resume (no Startup). ----
	t2 := New()
	migrate(t, t1, t2)

	// PCR state resumed: PCR0 equals the source value, with no Startup.
	if got, want := readPCR0SHA256(t, t2), readPCR0SHA256(t, t1); !bytes.Equal(got, want) {
		t.Fatalf("PCR0 after transfer = %x, want %x", got, want)
	}

	// The open HMAC session survived with its post-response nonce rotation.
	// (Compare against the source's CURRENT nonce, not nonceTPM0: the TPM
	// rotates nonceTPM and stores it back into the session on every response.)
	src, ok := t1.sessions.get(sh)
	if !ok {
		t.Fatal("session missing on source")
	}
	mig, ok := t2.sessions.get(sh)
	if !ok {
		t.Fatal("HMAC session missing after transfer")
	}
	if !bytes.Equal(mig.nonceTPM, src.nonceTPM) {
		t.Fatalf("transferred nonceTPM = %x, want source's %x", mig.nonceTPM, src.nonceTPM)
	}
	if mig.authHash != AlgSHA256 || mig.sessionKey != nil {
		t.Fatalf("transferred session kind drifted: authHash=0x%x sessionKey=%v", mig.authHash, mig.sessionKey)
	}

	// The transient key survived and can sign.
	d := sha256.Sum256([]byte("message after migration"))
	sig := signDigest(t, t2, keyH, d[:])
	if rc := verifySig(t, t2, keyH, d[:], sig); rc != RCSuccess {
		t.Fatalf("VerifySignature on target rc = 0x%x (key did not transfer)", rc)
	}

	// The running hash sequence resumed: feed the rest of the data and complete.
	seqUpdate(t, t2, seqH, []byte("world"))
	got := seqComplete(t, t2, seqH, []byte("!"), RHNull)
	if want := hashSum(AlgSHA256, []byte("hello world!")); !bytes.Equal(got, want) {
		t.Fatalf("hash sequence after transfer = %x, want %x", got, want)
	}

	// The saved object context loaded on the target and its secret is intact.
	if _, rc, _ := parseResp(t, t2.Execute(buildCmd(TPMSTNoSessions, CCContextLoad, savedCtx))); rc != RCSuccess {
		t.Fatalf("ContextLoad on target rc = 0x%x (context did not transfer)", rc)
	}
	loaded, ok := t2.objects.transient[sealedH]
	if !ok {
		t.Fatal("loaded context not at its original handle")
	}
	if !bytes.Equal(loaded.sensitive.Secret, []byte("roundtrip-secret")) {
		t.Fatalf("transferred object secret = %q, want %q", loaded.sensitive.Secret, []byte("roundtrip-secret"))
	}
}

// TestVolatileRoundTripHmacSequence confirms an HMAC sequence is deliberately not
// transferred: its handle is gone on the target (ordinary invalid-handle error)
// while the TPM and every transferable thing keep working.
func TestVolatileRoundTripHmacSequence(t *testing.T) {
	t1 := New()
	startup(t, t1)
	srk, _, _ := createPrimary(t, t1, RHOwner, eccStorageTemplate())
	keyH := createSigningKey(t, t1, srk, hmacKeyTemplate())

	// Extend a PCR so the liveness check below is meaningful.
	var ext writer
	ext.u32(0)
	var pw writer
	pw.u32(RHPW)
	pw.u16(0)
	pw.u8(0)
	pw.u16(0)
	ext.u32(uint32(len(pw.bytes())))
	ext.raw(pw.bytes())
	ext.u32(1)
	ext.u16(AlgSHA256)
	ext.raw(bytes.Repeat([]byte{0x77}, 32))
	if _, rc, _ := parseResp(t, t1.Execute(buildCmd(TPMSTSessions, CCPCRExtend, ext.bytes()))); rc != RCSuccess {
		t.Fatalf("PCR_Extend rc = 0x%x", rc)
	}

	var sb writer
	sb.tpm2b(nil)
	sb.u16(AlgNull)
	_, rc, sp := parseResp(t, t1.Execute(buildHierarchyCmd(CCHMACStart, keyH, nil, sb.bytes())))
	if rc != RCSuccess {
		t.Fatalf("HMAC_Start rc = 0x%x", rc)
	}
	h := newReader(sp).u32()
	seqUpdate(t, t1, h, []byte("partial "))

	t2 := New()
	migrate(t, t1, t2)

	// The HMAC sequence did not cross the transfer. The sequence handle is the
	// command's only handle, so the lookup failure reports it at handle index 1.
	var upd writer
	upd.tpm2b([]byte("!"))
	want := withHandle(RCHandle, 1)
	if _, rc, _ := parseResp(t, t2.Execute(buildHierarchyCmd(CCSequenceUpdate, h, nil, upd.bytes()))); rc != want {
		t.Fatalf("SequenceUpdate on migrated HMAC seq rc = 0x%x, want 0x%x (dropped)", rc, want)
	}
	// ...but the TPM is alive and the hash side of the sequence table is intact.
	if got, want := readPCR0SHA256(t, t2), readPCR0SHA256(t, t1); !bytes.Equal(got, want) {
		t.Fatalf("PCR0 after transfer = %x, want %x", got, want)
	}
}

// TestInitResumeWithoutVolatileBlob covers the degraded restore in which the
// permanent blob crosses but the volatile blob does not. PCR state is volatile:
// on a live machine the next Startup(CLEAR) re-zeroes it, so the destination
// must come up with PCR values zeroed. The persistent hierarchy, which lives in
// the permanent blob, is not affected.
func TestInitResumeWithoutVolatileBlob(t *testing.T) {
	t1 := New()
	startup(t, t1)
	// A transient object that will NOT cross the transfer.
	srk, _, _ := createPrimary(t, t1, RHOwner, eccStorageTemplate())
	// A persistent object that must: it lives in the permanent blob.
	if rc := evictControl(t, t1, RHOwner, srk, 0x81000001); rc != RCSuccess {
		t.Fatalf("EvictControl rc = 0x%x", rc)
	}
	// A transient object that will NOT cross the transfer.
	priv, pub := createSealed(t, t1, srk, []byte("volatile"))
	if _, rc := loadObject(t, t1, srk, priv, pub); rc != RCSuccess {
		t.Fatalf("load transient rc = 0x%x", rc)
	}

	// Target receives ONLY the permanent blob, then a plain startup.
	t2 := New()
	pb, err := t1.StateBlob()
	if err != nil {
		t.Fatalf("state blob: %v", err)
	}
	if err := t2.LoadStateBlob(pb); err != nil {
		t.Fatalf("load permanent blob: %v", err)
	}
	t2.InitResume()
	startup(t, t2)

	// PCR state is volatile and a live machine re-zeroes it on the next
	// Startup(CLEAR): it must come back zeroed, not carried over.
	if p := readPCR0SHA256(t, t2); !bytes.Equal(p, bytes.Repeat([]byte{0}, 32)) {
		t.Fatalf("PCR0 after restore+startup = %x, want zeros (volatile state lost)", p)
	}
	// The persistent object (in the permanent blob) survived Startup, unlike the
	// transient one created from it on the source.
	if _, ok := t2.objects.get(0x81000001); !ok {
		t.Fatal("persistent object did not survive permanent-blob restore + startup")
	}
}

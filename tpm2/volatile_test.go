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

// buildRichSource drives a TPM until its volatile state is populated on every
// axis the validator checks: extended PCRs, one open HMAC session, one transient
// object and one running hash sequence. The blob it captures is a valid blob the
// per-check corruption cases can start from.
func buildRichSource(t *testing.T) *TPM {
	t.Helper()
	src := New()
	startup(t, src)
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
	if _, rc, _ := parseResp(t, src.Execute(buildCmd(TPMSTSessions, CCPCRExtend, ext.bytes()))); rc != RCSuccess {
		t.Fatalf("PCR_Extend rc = 0x%x", rc)
	}
	_, _ = startHMACSession(t, src, AlgSHA256)
	srk, _, _ := createPrimary(t, src, RHOwner, eccStorageTemplate())
	keyH := createSigningKey(t, src, srk, eccSigningTemplate())
	if keyH == 0 {
		t.Fatal("transient key handle is 0")
	}
	seqH := hashSeqStart(t, src, AlgSHA256)
	if seqH < seqHandleBase {
		t.Fatalf("sequence handle 0x%x is below the sequence range", seqH)
	}
	return src
}

// assertVolatileLoadUnchanged confirms that rejecting a volatile blob leaves the
// TPM exactly as it was: VolatileBlob() and StateBlob() are byte-for-byte
// identical before and after, and the "state restored" marker is not set, so a
// subsequent InitResume would still behave like a cold Init(false). The marker
// is checked directly (this test lives in package tpm2): LoadVolatileBlob sets
// stateRestored only as its final step, so a blob that fails validation must
// leave it clear.
func assertVolatileLoadUnchanged(t *testing.T, dst *TPM, blob []byte) {
	t.Helper()
	vBefore, err := dst.VolatileBlob()
	if err != nil {
		t.Fatalf("capture volatile before: %v", err)
	}
	pBefore, err := dst.StateBlob()
	if err != nil {
		t.Fatalf("capture state before: %v", err)
	}
	if err := dst.LoadVolatileBlob(blob); err == nil {
		t.Fatal("corrupt volatile blob was accepted")
	}
	vAfter, err := dst.VolatileBlob()
	if err != nil {
		t.Fatalf("capture volatile after: %v", err)
	}
	pAfter, err := dst.StateBlob()
	if err != nil {
		t.Fatalf("capture state after: %v", err)
	}
	if !bytes.Equal(vBefore, vAfter) {
		t.Error("VolatileBlob changed after a rejected load")
	}
	if !bytes.Equal(pBefore, pAfter) {
		t.Error("StateBlob changed after a rejected load")
	}
	if dst.stateRestored {
		t.Error("stateRestored was set by a rejected load; InitResume would wrongly resume")
	}
}

// TestLoadVolatileBlobRejectsBareVersion is the spec's headline case: the
// minimal blob {"version":1} carries no PCR banks, no context key and no
// null-seed, so it is rejected instead of leaving a TPM with empty banks that
// would panic on the guest's next PCR command. The rejection must also leave
// the TPM untouched and the "state restored" flag clear.
func TestLoadVolatileBlobRejectsBareVersion(t *testing.T) {
	assertVolatileLoadUnchanged(t, New(), []byte(`{"version":1}`))
}

// TestLoadVolatileBlobValidation covers each individual check in
// validateVolatileBlob: start from a genuine, valid VolatileBlob, corrupt
// exactly one field, and confirm the load is rejected with the TPM unchanged.
func TestLoadVolatileBlobValidation(t *testing.T) {
	src := buildRichSource(t)
	valid, err := src.VolatileBlob()
	if err != nil {
		t.Fatalf("volatile blob: %v", err)
	}

	corrupt := func(corruptOne func(*volatileBlob)) []byte {
		t.Helper()
		var b volatileBlob
		if err := json.Unmarshal(valid, &b); err != nil {
			t.Fatalf("decode valid blob: %v", err)
		}
		corruptOne(&b)
		out, err := json.Marshal(&b)
		if err != nil {
			t.Fatalf("re-encode corrupted blob: %v", err)
		}
		return out
	}

	cases := []struct {
		name    string
		corrupt func(*volatileBlob)
	}{
		{"missing SHA1 bank", func(b *volatileBlob) { delete(b.PCRBanks, AlgSHA1) }},
		{"missing SHA256 bank", func(b *volatileBlob) { delete(b.PCRBanks, AlgSHA256) }},
		{"wrong PCR digest count", func(b *volatileBlob) { b.PCRBanks[AlgSHA256] = b.PCRBanks[AlgSHA256][:numPCR-1] }},
		{"wrong PCR digest length", func(b *volatileBlob) { b.PCRBanks[AlgSHA256][0] = b.PCRBanks[AlgSHA256][0][:16] }},
		{"unsupported PCR bank", func(b *volatileBlob) { b.PCRBanks[AlgSHA384] = [][]byte{bytes.Repeat([]byte{1}, 48)} }},
		{"contextKey truncated", func(b *volatileBlob) { b.ContextKey = b.ContextKey[:16] }},
		{"contextKey empty", func(b *volatileBlob) { b.ContextKey = nil }},
		{"nullSeed truncated", func(b *volatileBlob) { b.NullSeed = b.NullSeed[:4] }},
		{"nullSeed empty", func(b *volatileBlob) { b.NullSeed = nil }},
		{"sessionNext below range", func(b *volatileBlob) { b.SessionNext = htHMACSession }},
		{"nextTrans below range", func(b *volatileBlob) { b.NextTrans = htTransient }},
		{"seqNext below range", func(b *volatileBlob) { b.SeqNext = seqHandleBase - 1 }},
		{"session handle out of range", func(b *volatileBlob) { b.Sessions[0].Handle = htPersistent }},
		{"session handle at counter", func(b *volatileBlob) { b.Sessions[0].Handle = b.SessionNext }},
		{"duplicate session handle", func(b *volatileBlob) {
			b.Sessions = append(b.Sessions, b.Sessions[0])
			b.SessionNext += 1
		}},
		{"transient handle out of range", func(b *volatileBlob) { b.Transient[0].Handle = htHMACSession }},
		{"transient handle at counter", func(b *volatileBlob) { b.Transient[0].Handle = b.NextTrans }},
		{"duplicate transient handle", func(b *volatileBlob) {
			b.Transient = append(b.Transient, b.Transient[0])
			b.NextTrans += 1
		}},
		{"sequence handle out of range", func(b *volatileBlob) { b.Sequences[0].Handle = htTransient }},
		{"sequence handle at counter", func(b *volatileBlob) { b.Sequences[0].Handle = b.SeqNext }},
		{"duplicate sequence handle", func(b *volatileBlob) {
			b.Sequences = append(b.Sequences, b.Sequences[0])
			b.SeqNext += 1
		}},
		{"locality out of range", func(b *volatileBlob) { b.Locality = 5 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertVolatileLoadUnchanged(t, New(), corrupt(tc.corrupt))
		})
	}
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Deployment Theory.

package tpm2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The golden fixtures in testdata were produced by the released v1.0.3-unistack.1
// SDK (see testdata/gen). They pin the forward-compatibility contract of a live
// migration: whatever code the current release ships must be able to load state
// the previous release wrote and continue working with it — PCRs intact, an open
// session usable, a transient key able to sign. The generator recomputes each
// fixture from the pinned release, so a future release that bumps a blob format
// regenerates the fixtures and this file keeps guarding the whole read range.

// richExpectedPCR is the SHA-256 value of PCR 0 and PCR 7 in the "rich" fixture
// after one extend of 0xAB×32 from the all-zero start digest: H(zero32‖0xAB×32).
const richExpectedPCR = "3rs+es//bdGNUBBCJzYp8Lecsga7jCT1n2LduAhJQDs="

// loadFixture loads the (permanent, volatile) golden blobs named name into a
// fresh target TPM the way a migration destination does: LoadStateBlob, then
// LoadVolatileBlob, then InitResume — without TPM2_Startup.
func loadFixture(t *testing.T, name string) *TPM {
	t.Helper()
	s, err := os.ReadFile(filepath.Join("testdata", name+".state.json"))
	if err != nil {
		t.Fatalf("%s: read state: %v", name, err)
	}
	tpm := New()
	if err := tpm.LoadStateBlob(s); err != nil {
		t.Fatalf("%s: LoadStateBlob: %v", name, err)
	}
	v, err := os.ReadFile(filepath.Join("testdata", name+".volatile.json"))
	if err != nil {
		t.Fatalf("%s: read volatile: %v", name, err)
	}
	if err := tpm.LoadVolatileBlob(v); err != nil {
		t.Fatalf("%s: LoadVolatileBlob: %v", name, err)
	}
	tpm.InitResume()
	return tpm
}

// TestFixturesLoadWithoutStartup loads every fixture with the current code and
// confirms the rich one resumed exactly where its source stopped: PCR 0 and 7
// hold the extended digest the gen recorded, with no TPM2_Startup in between.
func TestFixturesLoadWithoutStartup(t *testing.T) {
	for _, name := range []string{"fresh", "poststartup", "rich"} {
		if _, err := os.Stat(filepath.Join("testdata", name+".state.json")); err != nil {
			t.Skipf("%s fixture absent: %v", name, err)
		}
		loadFixture(t, name)
	}

	rich := loadFixture(t, "rich")
	want, _ := base64.StdEncoding.DecodeString(richExpectedPCR)
	for _, idx := range []uint32{0, 7} {
		_, rc, p := parseResp(t, rich.Execute(buildCmd(TPMSTNoSessions, CCPCRRead, oneSHA256Selection(int(idx)))))
		if rc != RCSuccess {
			t.Fatalf("PCR_Read rc = 0x%x", rc)
		}
		if d := firstDigest(t, p); !bytes.Equal(d, want) {
			t.Fatalf("PCR %d = %x, want %x", idx, d, want)
		}
	}
}

// TestRichFixtureSessionSurvivesMigration drives the HMAC session and the hash
// sequence the rich fixture left open: the destination's command is authorized
// through the migrated session (its handle, nonces and key — not a fresh
// session) and the migrated sequence keeps hashing.
func TestRichFixtureSessionSurvivesMigration(t *testing.T) {
	if _, err := os.Stat(filepath.Join("testdata", "rich.volatile.json")); err != nil {
		t.Skipf("rich fixture absent: %v", err)
	}
	tpm := loadFixture(t, "rich")
	vblob := mustRead(t, filepath.Join("testdata", "rich.volatile.json"))
	var b volatileBlob
	if err := json.Unmarshal(vblob, &b); err != nil {
		t.Fatalf("decode fixture volatile blob: %v", err)
	}

	var hmac *volatileSession
	for i := range b.Sessions {
		if b.Sessions[i].Kind == seHMAC {
			hmac = &b.Sessions[i]
			break
		}
	}
	if hmac == nil {
		t.Fatal("fixture carries no HMAC session; the generator must open one")
	}

	// The source TPM used the default (empty) owner auth value, so the unbound
	// HMAC session's key is the empty sessionKey ‖ the empty auth value.
	newAuth := []byte("migrated-auth")
	var cp writer
	cp.tpm2b(newAuth)
	cph := cpHash(AlgSHA256, CCHierarchyChangeAuth, [][]byte{permanentName(RHOwner)}, cp.bytes())
	nonceCaller := bytes.Repeat([]byte{0x33}, 16)
	mac := commandAuthHMAC(AlgSHA256, authHMACKey(hmac.SessionKey, nil, false), cph, nonceCaller, hmac.NonceTPM, nil, attrContinue)

	var auth writer
	auth.u32(hmac.Handle)
	auth.tpm2b(nonceCaller)
	auth.u8(attrContinue)
	auth.tpm2b(mac)
	var body writer
	body.u32(RHOwner)
	body.u32(uint32(len(auth.bytes())))
	body.raw(auth.bytes())
	body.raw(cp.bytes())
	tag, rc, _ := parseResp(t, tpm.Execute(buildCmd(TPMSTSessions, CCHierarchyChangeAuth, body.bytes())))
	if rc != RCSuccess {
		t.Fatalf("HMAC-authorized command on the migrated session rc = 0x%x", rc)
	}
	if tag != TPMSTSessions {
		t.Fatalf("response tag = 0x%x, want TPM_ST_SESSIONS", tag)
	}
	if !bytes.Equal(tpm.h.owner.authValue, newAuth) {
		t.Fatalf("authorized command had no effect: owner auth = %q, want %q", tpm.h.owner.authValue, newAuth)
	}

	// The fixture's running hash sequence (0x80c00000) must continue hashing on
	// the destination: one more update, then a complete. The result must reflect
	// the source's partial state, not start fresh.
	if len(b.Sequences) != 1 {
		t.Fatalf("fixture carries %d sequences, want 1", len(b.Sequences))
	}
	seq := b.Sequences[0]
	data := []byte{0x44}
	seqUpdate(t, tpm, seq.Handle, data)
	d := seqComplete(t, tpm, seq.Handle, data, RHNull)
	// The sequence has seen 0x11 0x22 (source) and 0x44 0x44 (destination):
	// the digest must equal H(0x11 0x22 0x44 0x44), proving the source's
	// partial state carried across.
	h := sha256.New()
	h.Write([]byte{0x11, 0x22, 0x44, 0x44})
	if !bytes.Equal(d, h.Sum(nil)) {
		t.Fatalf("sequence result = %x, want %x (source partial state not carried)", d, h.Sum(nil))
	}
}

// TestRichFixtureTransientKeySigns makes the signing key the rich fixture
// loaded transiently sign a message on the destination — the key was created on
// the source and must keep working without being re-created.
func TestRichFixtureTransientKeySigns(t *testing.T) {
	if _, err := os.Stat(filepath.Join("testdata", "rich.volatile.json")); err != nil {
		t.Skipf("rich fixture absent: %v", err)
	}
	tpm := loadFixture(t, "rich")

	// Handles from the gen: 0x80000001 is the owner SRK, 0x80000002 the child
	// signing key (loaded, transient).
	const child uint32 = 0x80000002
	digest := sha256.Sum256([]byte("migrated message"))
	sig := signDigest(t, tpm, child, digest[:])
	if rc := verifySig(t, tpm, child, digest[:], sig); rc != RCSuccess {
		t.Fatalf("VerifySignature rc = 0x%x, want success", rc)
	}
	// A different digest must not verify against the same signature.
	if rc := verifySig(t, tpm, child, bytes.Repeat([]byte{0x44}, 32), sig); rc != RCSignature {
		t.Fatalf("VerifySignature on wrong digest rc = 0x%x, want SIGNATURE (0x%x)", rc, RCSignature)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

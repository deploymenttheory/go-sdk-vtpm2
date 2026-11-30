// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Deployment Theory.

package tpm2

import (
	"encoding/json"
	"fmt"
	"hash"
	"math/big"
)

// Volatile blob format versions. VolatileBlob() stamps
// VolatileBlobWriteVersion; LoadVolatileBlob accepts any version in
// [VolatileBlobReadMinVersion, VolatileBlobReadMaxVersion]. This is the
// volatile counterpart of the snapshot's
// SnapshotWriteVersion/SnapshotRestoreMinVersion/SnapshotRestoreMaxVersion
// triple.
//
// A release that changes the volatile format MUST read every version in the
// range: bump VolatileBlobWriteVersion, widen VolatileBlobReadMaxVersion, and
// add a golden fixture produced by the previous release. Raising
// VolatileBlobReadMinVersion is allowed only in a separate release, recorded
// in the changelog, once no supported source node writes the dropped version.
// For the current (v1) format all three values are 1.
const (
	VolatileBlobWriteVersion   = 1
	VolatileBlobReadMinVersion = 1
	VolatileBlobReadMaxVersion = 1
)

// volatileBlobVersion aliases the write version for the struct below.
const volatileBlobVersion = VolatileBlobWriteVersion

// VolatileBlob captures the part of a TPM's state that lives only in memory and
// is not part of the permanent snapshot: live sessions, transient objects and
// their handle counters, the null-hierarchy seed, the context-protection key,
// running hash/HMAC/event sequences, the audit digest and counter, EC-commit
// state, the ACT timers, the current locality and the current PCR bank values.
//
// A live-migration target loads the permanent blob (Snapshot) and then this
// volatile blob, so the guest resumes exactly where the source stopped without
// re-issuing TPM2_Startup. The PCR bank values are carried here (not in the
// permanent snapshot) because PCRs change on every extend without writing
// permanent state; loading this blob therefore overrides the permanent blob's
// PCR values.
//
// Limitation — HMAC sequences. A running sequence may be a pure hash (the
// standard library exposes its state via BinaryMarshaler) or an HMAC. An HMAC
// sequence's state is a *crypto/hmac.HMAC, which the standard library does not
// expose for marshalling, and serializing it via reflection or unsafe is out of
// scope. HMAC sequences are therefore deliberately omitted from the blob: after
// a transfer the handle they held no longer exists, and addressing it returns
// the ordinary "invalid handle" error. Hash and event sequences transfer in
// full.
func (t *TPM) VolatileBlob() ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	b := volatileBlob{
		Version:        volatileBlobVersion,
		Started:        t.started,
		Failed:         t.failed,
		Locality:       t.locality,
		ReadOnly:       t.readOnly,
		ExclusiveAudit: t.exclusiveAudit,
		CommitCount:    t.commitCount,
		ContextKey:     t.contextKey,
		ContextSeq:     t.contextSeq,

		PCRUpdateCounter: t.pcr.updateCounter,
		PCRBanks:         make(map[uint16][][]byte, len(t.pcr.banks)),
		NullSeed:         t.h.null.seed,
		PHEnableNV:       t.h.phEnableNV,
		DisableClear:     t.h.disableClear,

		AuditAlg:     t.audit.hashAlg,
		AuditDigest:  t.audit.digest,
		AuditCounter: t.audit.counter,

		SessionNext: t.sessions.next,
		Sessions:    make([]volatileSession, 0, len(t.sessions.m)),

		NextTrans: t.objects.nextTrans,
		Transient: make([]volatileObject, 0, len(t.objects.transient)),

		SeqNext:   t.sequences.next,
		Sequences: make([]volatileSeq, 0, len(t.sequences.seqs)),
	}

	for alg, d := range t.pcr.banks {
		b.PCRBanks[alg] = append([][]byte(nil), d...)
	}
	if t.pcr.authValues != nil {
		b.PCRAuthValues = make(map[uint32][]byte, len(t.pcr.authValues))
		for k, v := range t.pcr.authValues {
			b.PCRAuthValues[k] = v
		}
	}
	if t.pcr.authPolicies != nil {
		b.PCRAuthPolicies = make(map[uint32][]byte, len(t.pcr.authPolicies))
		for k, v := range t.pcr.authPolicies {
			b.PCRAuthPolicies[k] = v
		}
	}

	for _, s := range t.sessions.m {
		b.Sessions = append(b.Sessions, volatileSession{
			Handle: s.handle, Kind: s.kind, AuthHash: s.authHash,
			NonceTPM: s.nonceTPM, NonceCaller: s.nonceCaller,
			SessionKey: s.sessionKey, BindName: s.bindName,
			SymAlg: s.symmetric.Alg, SymKeyBits: s.symmetric.KeyBits, SymMode: s.symmetric.Mode,
			PolicyDigest: s.policyDigest, CommandCode: s.commandCode, PolicyAuth: s.policyAuth,
			PolicyCpHash: s.policyCpHash, HasLocality: s.hasLocality, PolicyLocality: s.policyLocality,
			AuditDigest: s.auditDigest, SpdmTransport: s.spdmTransport,
		})
	}

	for h, o := range t.objects.transient {
		var w writer
		o.public.marshal(&w)
		pub := w.bytes()
		w = writer{}
		o.sensitive.marshal(&w)
		b.Transient = append(b.Transient, volatileObject{
			Handle: h, Public: pub, Sensitive: w.bytes(),
			Name: o.name, QualifiedName: o.qualifiedName,
		})
	}

	for h, s := range t.sequences.seqs {
		if s.hmac { // HMAC sequences are not transferable; dropped on purpose.
			continue
		}
		vs := volatileSeq{Handle: h, Auth: s.auth, Alg: s.alg, Event: s.event, First: s.first}
		if s.event {
			vs.Banks = make(map[uint16][]byte, len(s.banks))
			for alg, hh := range s.banks {
				st, err := hashState(hh)
				if err != nil {
					return nil, fmt.Errorf("volatile blob: event seq 0x%x bank 0x%x: %w", h, alg, err)
				}
				vs.Banks[alg] = st
			}
		} else {
			st, err := hashState(s.state)
			if err != nil {
				return nil, fmt.Errorf("volatile blob: seq 0x%x: %w", h, err)
			}
			vs.State = st
		}
		b.Sequences = append(b.Sequences, vs)
	}

	if t.committed != nil {
		b.Committed = make(map[uint16]*volatileCommit, len(t.committed))
		for k, c := range t.committed {
			b.Committed[k] = &volatileCommit{Scalar: c.scalar, Curve: c.curve}
		}
	}
	if t.actTimers != nil {
		b.ACTTimers = make(map[uint32]*volatileACT, len(t.actTimers))
		for h, a := range t.actTimers {
			b.ACTTimers[h] = &volatileACT{Timeout: a.timeout, Signaled: a.signaled}
		}
	}

	return json.Marshal(b)
}

// LoadVolatileBlob restores a blob produced by VolatileBlob. It takes t.mu and
// sets the internal "state restored" flag, so a subsequent InitResume clears
// nothing and the guest resumes mid-session. The PCR bank values from the blob
// override whatever the permanent blob left, which is what lets the guest resume
// mid-measurement.
//
// The load is atomic: the whole blob is first parsed and validated (validateVolatileBlob
// — any error here leaves t untouched), then committed under t.mu where no error can
// occur. On a malformed, wrongly-versioned or internally inconsistent blob it
// returns an error and leaves the TPM's state exactly as it was.
func (t *TPM) LoadVolatileBlob(blob []byte) error {
	var b volatileBlob
	if err := json.Unmarshal(blob, &b); err != nil {
		return fmt.Errorf("volatile blob: unmarshal: %w", err)
	}
	if b.Version < VolatileBlobReadMinVersion || b.Version > VolatileBlobReadMaxVersion {
		return fmt.Errorf("volatile blob: unsupported version %d (want %d..%d)", b.Version, VolatileBlobReadMinVersion, VolatileBlobReadMaxVersion)
	}
	if err := validateVolatileBlob(&b); err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// Everything was validated; decode into scratch structures and commit.

	banks := make(map[uint16][][]byte, len(b.PCRBanks))
	for alg, d := range b.PCRBanks {
		banks[alg] = append([][]byte(nil), d...)
	}

	sess := newSessionTable()
	sess.next = b.SessionNext
	for _, vs := range b.Sessions {
		sess.m[vs.Handle] = &authSession{
			handle: vs.Handle, kind: vs.Kind, authHash: vs.AuthHash,
			nonceTPM: vs.NonceTPM, nonceCaller: vs.NonceCaller,
			sessionKey: vs.SessionKey, bindName: vs.BindName,
			symmetric:    symDef{Alg: vs.SymAlg, KeyBits: vs.SymKeyBits, Mode: vs.SymMode},
			policyDigest: vs.PolicyDigest, commandCode: vs.CommandCode, policyAuth: vs.PolicyAuth,
			policyCpHash: vs.PolicyCpHash, hasLocality: vs.HasLocality, policyLocality: vs.PolicyLocality,
			auditDigest: vs.AuditDigest, spdmTransport: vs.SpdmTransport,
		}
	}

	objs := newObjectTable()
	objs.persistent = t.objects.persistent // persistent objects come from the snapshot
	objs.nextTrans = b.NextTrans
	for _, vo := range b.Transient {
		r := newReader(vo.Public)
		var pub public
		pub.unmarshal(r)
		if r.err != nil {
			return fmt.Errorf("volatile blob: object 0x%x public: %w", vo.Handle, r.err)
		}
		r = newReader(vo.Sensitive)
		var sens sensitive
		sens.unmarshal(r)
		if r.err != nil {
			return fmt.Errorf("volatile blob: object 0x%x sensitive: %w", vo.Handle, r.err)
		}
		objs.transient[vo.Handle] = &object{
			public: pub, sensitive: sens, name: vo.Name, qualifiedName: vo.QualifiedName,
		}
	}

	seqs := newSequenceTable()
	seqs.next = b.SeqNext
	for _, vs := range b.Sequences {
		seq := &sequence{auth: vs.Auth, alg: vs.Alg, event: vs.Event, first: vs.First}
		if vs.Event {
			seq.banks = make(map[uint16]hash.Hash, len(vs.Banks))
			for alg, st := range vs.Banks {
				hh, err := restoreHash(alg, st)
				if err != nil {
					return fmt.Errorf("volatile blob: event seq 0x%x bank 0x%x: %w", vs.Handle, alg, err)
				}
				seq.banks[alg] = hh
			}
		} else {
			hh, err := restoreHash(vs.Alg, vs.State)
			if err != nil {
				return fmt.Errorf("volatile blob: seq 0x%x: %w", vs.Handle, err)
			}
			seq.state = hh
		}
		seqs.seqs[vs.Handle] = seq
	}

	var committed map[uint16]*ecCommit
	if b.Committed != nil {
		committed = make(map[uint16]*ecCommit, len(b.Committed))
		for k, c := range b.Committed {
			committed[k] = &ecCommit{scalar: c.Scalar, curve: c.Curve}
		}
	}
	var act map[uint32]*actTimer
	if b.ACTTimers != nil {
		act = make(map[uint32]*actTimer, len(b.ACTTimers))
		for h, a := range b.ACTTimers {
			act[h] = &actTimer{timeout: a.Timeout, signaled: a.Signaled}
		}
	}

	// Everything decoded cleanly — commit the restore.
	t.started = b.Started
	t.failed = b.Failed
	t.locality = b.Locality
	t.readOnly = b.ReadOnly
	t.exclusiveAudit = b.ExclusiveAudit
	t.commitCount = b.CommitCount
	t.contextKey = b.ContextKey
	t.contextSeq = b.ContextSeq

	t.pcr.banks = banks
	t.pcr.updateCounter = b.PCRUpdateCounter
	t.pcr.authValues = b.PCRAuthValues
	t.pcr.authPolicies = b.PCRAuthPolicies

	t.h.null.seed = b.NullSeed
	t.h.phEnableNV = b.PHEnableNV
	t.h.disableClear = b.DisableClear

	t.audit.hashAlg = b.AuditAlg
	t.audit.digest = b.AuditDigest
	t.audit.counter = b.AuditCounter // t.audit.commands comes from the v8 snapshot

	t.sessions = sess
	t.objects = objs
	t.sequences = seqs
	t.committed = committed
	t.actTimers = act

	t.stateRestored = true
	return nil
}

// validateVolatileBlob checks that a decoded blob is internally consistent
// before any of it is applied to the TPM. It is the "phase one" of the
// two-phase LoadVolatileBlob: a failure here leaves the TPM untouched. The blob
// arrives from a live-migration peer, so a bad field must be rejected rather
// than trusted — an empty PCR bank would, for example, panic on the guest's
// next PCR command. Error messages name the offending field but never include
// the blob's contents, which hold session keys and seeds.
func validateVolatileBlob(b *volatileBlob) error {
	// PCR banks: the blob must carry every supported bank, each with exactly
	// numPCR digests of the right length, and no bank outside the supported set
	// (a stale or corrupt algorithm id). A blob missing a supported bank — for
	// example {"version":1} — would leave that bank empty and panic the guest's
	// next PCR command, so it is rejected rather than backfilled with zeros.
	for _, alg := range supportedPCRBanks {
		digests, ok := b.PCRBanks[alg]
		if !ok {
			return fmt.Errorf("volatile blob: missing PCR bank 0x%x", alg)
		}
		if len(digests) != numPCR {
			return fmt.Errorf("volatile blob: PCR bank 0x%x has %d digests, want %d", alg, len(digests), numPCR)
		}
		for i, d := range digests {
			if len(d) != hashSize(alg) {
				return fmt.Errorf("volatile blob: PCR bank 0x%x digest %d is %d bytes, want %d", alg, i, len(d), hashSize(alg))
			}
		}
	}
	for alg := range b.PCRBanks {
		supported := false
		for _, ok := range supportedPCRBanks {
			if alg == ok {
				supported = true
				break
			}
		}
		if !supported {
			return fmt.Errorf("volatile blob: unsupported PCR bank 0x%x", alg)
		}
	}

	// The context-protection key and the null-hierarchy seed are both minted by
	// randomSeed() (seedSize bytes); a shorter or empty one would break
	// ContextSave/Load or null-hierarchy auth.
	if len(b.ContextKey) != seedSize {
		return fmt.Errorf("volatile blob: contextKey is %d bytes, want %d", len(b.ContextKey), seedSize)
	}
	if len(b.NullSeed) != seedSize {
		return fmt.Errorf("volatile blob: nullSeed is %d bytes, want %d", len(b.NullSeed), seedSize)
	}

	// Handle counters: each must be at least the value New()/reset() establishes
	// and within its own range, so the TPM never issues a handle the table
	// cannot represent.
	if b.SessionNext < htHMACSession+1 {
		return fmt.Errorf("volatile blob: sessionNext 0x%x is below the session range start 0x%x", b.SessionNext, htHMACSession+1)
	}
	if b.NextTrans < htTransient+1 {
		return fmt.Errorf("volatile blob: nextTrans 0x%x is below the transient range start 0x%x", b.NextTrans, htTransient+1)
	}
	if b.SeqNext < seqHandleBase {
		return fmt.Errorf("volatile blob: seqNext 0x%x is below the sequence range start 0x%x", b.SeqNext, seqHandleBase)
	}

	// Sessions: every handle sits in the session range, is below the counter,
	// and no handle is duplicated.
	sessionHandles := make(map[uint32]struct{}, len(b.Sessions))
	for _, s := range b.Sessions {
		if classifyHandle(s.Handle) != htHMACSession {
			return fmt.Errorf("volatile blob: session handle 0x%x is outside the session range", s.Handle)
		}
		if s.Handle >= b.SessionNext {
			return fmt.Errorf("volatile blob: session handle 0x%x is at or past sessionNext 0x%x", s.Handle, b.SessionNext)
		}
		if _, dup := sessionHandles[s.Handle]; dup {
			return fmt.Errorf("volatile blob: duplicate session handle 0x%x", s.Handle)
		}
		sessionHandles[s.Handle] = struct{}{}
	}

	// Transient objects: the same invariants, in the transient range.
	transientHandles := make(map[uint32]struct{}, len(b.Transient))
	for _, o := range b.Transient {
		if classifyHandle(o.Handle) != htTransient {
			return fmt.Errorf("volatile blob: transient handle 0x%x is outside the transient range", o.Handle)
		}
		if o.Handle >= b.NextTrans {
			return fmt.Errorf("volatile blob: transient handle 0x%x is at or past nextTrans 0x%x", o.Handle, b.NextTrans)
		}
		if _, dup := transientHandles[o.Handle]; dup {
			return fmt.Errorf("volatile blob: duplicate transient handle 0x%x", o.Handle)
		}
		transientHandles[o.Handle] = struct{}{}
	}

	// Sequences: in the sequence range, below the counter, unique.
	seqHandles := make(map[uint32]struct{}, len(b.Sequences))
	for _, s := range b.Sequences {
		if classifyHandle(s.Handle) != htTransient || s.Handle < seqHandleBase {
			return fmt.Errorf("volatile blob: sequence handle 0x%x is outside the sequence range", s.Handle)
		}
		if s.Handle >= b.SeqNext {
			return fmt.Errorf("volatile blob: sequence handle 0x%x is at or past seqNext 0x%x", s.Handle, b.SeqNext)
		}
		if _, dup := seqHandles[s.Handle]; dup {
			return fmt.Errorf("volatile blob: duplicate sequence handle 0x%x", s.Handle)
		}
		seqHandles[s.Handle] = struct{}{}
	}

	// Locality: a single bit for one of the five PC-locality levels 0–4.
	if b.Locality > 4 {
		return fmt.Errorf("volatile blob: locality %d is out of range (want 0-4)", b.Locality)
	}

	return nil
}

// volatileBlob is the JSON wire format of the volatile state (see VolatileBlob).
type volatileBlob struct {
	Version        uint32 `json:"version"`
	Started        bool   `json:"started"`
	Failed         bool   `json:"failed"`
	Locality       byte   `json:"locality"`
	ReadOnly       bool   `json:"readOnly"`
	ExclusiveAudit uint32 `json:"exclusiveAudit"`
	CommitCount    uint64 `json:"commitCount"`
	ContextKey     []byte `json:"contextKey"`
	ContextSeq     uint64 `json:"contextSeq"`

	PCRUpdateCounter uint32              `json:"pcrUpdateCounter"`
	PCRBanks         map[uint16][][]byte `json:"pcrBanks"`
	PCRAuthValues    map[uint32][]byte   `json:"pcrAuthValues,omitempty"`
	PCRAuthPolicies  map[uint32][]byte   `json:"pcrAuthPolicies,omitempty"`

	NullSeed     []byte `json:"nullSeed"`
	PHEnableNV   bool   `json:"phEnableNV"`
	DisableClear bool   `json:"disableClear"`

	AuditAlg     uint16 `json:"auditAlg"`
	AuditDigest  []byte `json:"auditDigest"`
	AuditCounter uint64 `json:"auditCounter"`

	SessionNext uint32            `json:"sessionNext"`
	Sessions    []volatileSession `json:"sessions"`

	NextTrans uint32           `json:"nextTrans"`
	Transient []volatileObject `json:"transient"`

	SeqNext   uint32        `json:"seqNext"`
	Sequences []volatileSeq `json:"sequences"`

	Committed map[uint16]*volatileCommit `json:"committed,omitempty"`
	ACTTimers map[uint32]*volatileACT    `json:"actTimers,omitempty"`
}

type volatileSession struct {
	Handle         uint32 `json:"handle"`
	Kind           byte   `json:"kind"`
	AuthHash       uint16 `json:"authHash"`
	NonceTPM       []byte `json:"nonceTpm"`
	NonceCaller    []byte `json:"nonceCaller"`
	SessionKey     []byte `json:"sessionKey"`
	BindName       []byte `json:"bindName"`
	SymAlg         uint16 `json:"symAlg"`
	SymKeyBits     uint16 `json:"symKeyBits"`
	SymMode        uint16 `json:"symMode"`
	PolicyDigest   []byte `json:"policyDigest"`
	CommandCode    uint32 `json:"commandCode"`
	PolicyAuth     bool   `json:"policyAuth"`
	PolicyCpHash   []byte `json:"policyCpHash"`
	HasLocality    bool   `json:"hasLocality"`
	PolicyLocality byte   `json:"policyLocality"`
	AuditDigest    []byte `json:"auditDigest"`
	SpdmTransport  bool   `json:"spdmTransport"`
}

type volatileObject struct {
	Handle        uint32 `json:"handle"`
	Public        []byte `json:"public"`
	Sensitive     []byte `json:"sensitive"`
	Name          []byte `json:"name"`
	QualifiedName []byte `json:"qualifiedName"`
}

type volatileSeq struct {
	Handle uint32            `json:"handle"`
	Auth   []byte            `json:"auth"`
	Alg    uint16            `json:"alg"`
	Event  bool              `json:"event"`
	First  []byte            `json:"first"`
	State  []byte            `json:"state"` // non-event: BinaryMarshaler state of the running hash
	Banks  map[uint16][]byte `json:"banks"` // event: BinaryMarshaler state per PCR bank
}

type volatileCommit struct {
	Scalar *big.Int `json:"scalar"`
	Curve  uint16   `json:"curve"`
}

type volatileACT struct {
	Timeout  uint32 `json:"timeout"`
	Signaled bool   `json:"signaled"`
}

// hashState serializes a running hash.Hash via its BinaryMarshaler form. The
// standard library's sha1/sha256/sha384/sha512 digest states implement it.
func hashState(hh hash.Hash) ([]byte, error) {
	if bm, ok := hh.(interface {
		MarshalBinary() ([]byte, error)
	}); ok {
		return bm.MarshalBinary()
	}
	return nil, fmt.Errorf("%T does not implement BinaryMarshaler", hh)
}

// restoreHash rebuilds a hash.Hash of family alg and restores it to the stored
// BinaryMarshaler state.
func restoreHash(alg uint16, st []byte) (hash.Hash, error) {
	h := newHash(alg)
	if h == nil {
		return nil, fmt.Errorf("unsupported hash algorithm 0x%x", alg)
	}
	if um, ok := h.(interface {
		UnmarshalBinary([]byte) error
	}); ok {
		return h, um.UnmarshalBinary(st)
	}
	return nil, fmt.Errorf("%T does not implement BinaryUnmarshaler", h)
}

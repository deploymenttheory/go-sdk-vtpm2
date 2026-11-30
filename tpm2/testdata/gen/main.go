// Command gen regenerates the golden vTPM migration fixtures in the parent
// testdata directory. It is pinned to the released v1.0.3-unistack.1 SDK (see
// this directory's go.mod) and drives that release's TPM only through its
// exported API, building each raw TPM2 command by hand so the resulting blobs
// are guaranteed to be byte-compatible with what that release wrote.
//
// It produces three fixtures, each a (state, volatile) pair:
//
//	fresh           a TPM that never received TPM2_Startup
//	poststartup     a TPM that started up but carries no sessions
//	rich            a fully-populated TPM: extended PCRs, an open HMAC session,
//	                an open policy session, a loaded transient signing key, an
//	                NV index and a running (not finished) hash sequence
//
// The rich fixture's expected PCR digests are deterministic (they derive from
// the fixed extend data here), so the load test recomputes them instead of us
// recording them; the generator prints them for reference.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"

	"github.com/deploymenttheory/go-sdk-vtpm2/tpm2"
)

// Wire-format constants that are not exported by the SDK.
const (
	seHMAC   = byte(0x00) // TPM_SE_HMAC
	sePolicy = byte(0x01) // TPM_SE_POLICY

	headerLen = 10

	stNoSession = uint16(0x8001)
	stSessions  = uint16(0x8002)

	// htNVIndex is the base of the NV index handle range.
	htNVIndex = uint32(0x01000000)
)

// bbuf is a big-endian byte buffer, mirroring the SDK's internal writer.
type bbuf struct{ b []byte }

func (w *bbuf) u8(v byte)      { w.b = append(w.b, v) }
func (w *bbuf) u16(v uint16)   { w.b = append(w.b, byte(v>>8), byte(v)) }
func (w *bbuf) u32(v uint32)   { w.b = append(w.b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v)) }
func (w *bbuf) raw(p []byte)   { w.b = append(w.b, p...) }
func (w *bbuf) tpm2b(p []byte) { w.u16(uint16(len(p))); w.b = append(w.b, p...) }
func (w *bbuf) bytes() []byte  { return w.b }

func buildCmd(tag uint16, code uint32, params []byte) []byte {
	out := make([]byte, headerLen)
	binary.BigEndian.PutUint16(out[0:], tag)
	binary.BigEndian.PutUint32(out[2:], uint32(headerLen+len(params)))
	binary.BigEndian.PutUint32(out[6:], code)
	return append(out, params...)
}

// buildHierCmd frames a command whose single handle is authorized with RHPW
// (password) authorization: handle + authSize + auth area + params.
func buildHierCmd(cc, authHandle uint32, params []byte) []byte {
	var auth bbuf
	auth.u32(tpm2.RHPW)
	auth.u16(0)
	auth.u8(0)
	auth.tpm2b(nil) // empty password
	var body bbuf
	body.u32(authHandle)
	body.u32(uint32(len(auth.bytes())))
	body.raw(auth.bytes())
	body.raw(params)
	return buildCmd(stSessions, cc, body.bytes())
}

// exec runs a full command and returns the parameter area of the response,
// failing on any non-success result code.
func exec(tpm *tpm2.TPM, cmd []byte) ([]byte, error) {
	resp := tpm.Execute(cmd)
	if len(resp) < headerLen {
		return nil, fmt.Errorf("response %d bytes < header %d", len(resp), headerLen)
	}
	size := binary.BigEndian.Uint32(resp[2:])
	rc := binary.BigEndian.Uint32(resp[6:])
	if int(size) != len(resp) {
		return nil, fmt.Errorf("responseSize %d != actual %d", size, len(resp))
	}
	if rc != tpm2.RCSuccess {
		return nil, fmt.Errorf("cmd 0x%08x rc 0x%08x", binary.BigEndian.Uint32(cmd[6:10]), rc)
	}
	return resp[headerLen:], nil
}

func extendPCR(tpm *tpm2.TPM, pcr uint32, digest []byte) error {
	var p bbuf
	p.u32(pcr)
	var auth bbuf
	auth.u32(tpm2.RHPW)
	auth.u16(0)
	auth.u8(0)
	auth.u16(0) // empty password
	p.u32(uint32(len(auth.bytes())))
	p.raw(auth.bytes())
	p.u32(1) // one digest value
	p.u16(tpm2.AlgSHA256)
	p.raw(digest)
	_, err := exec(tpm, buildCmd(stSessions, tpm2.CCPCRExtend, p.bytes()))
	return err
}

func startSession(tpm *tpm2.TPM, se byte, authHash uint16) (uint32, error) {
	var w bbuf
	w.u32(tpm2.RHNull)
	w.u32(tpm2.RHNull)
	w.tpm2b(make([]byte, 16)) // nonceCaller
	w.tpm2b(nil)
	w.u8(se)
	w.u16(tpm2.AlgNull)
	w.u16(authHash)
	out, err := exec(tpm, buildCmd(stNoSession, tpm2.CCStartAuthSession, w.bytes()))
	if err != nil {
		return 0, err
	}
	if len(out) < 4 {
		return 0, fmt.Errorf("StartAuthSession short response")
	}
	return binary.BigEndian.Uint32(out[0:4]), nil
}

// symDef marshals a symmetric definition: u16(Alg); if non-NULL, u16(KeyBits)
// u16(Mode).
func symDef(alg, keyBits, mode uint16) []byte {
	var w bbuf
	w.u16(alg)
	if alg != tpm2.AlgNull {
		w.u16(keyBits)
		w.u16(mode)
	}
	return w.bytes()
}

// eccParams marshals the ECC per-type params (symDef, scheme, curve, KDF).
func eccParams(sd []byte, scheme uint16) []byte {
	var w bbuf
	w.raw(sd)
	if scheme != tpm2.AlgNull {
		w.u16(scheme)
		w.u16(tpm2.AlgSHA256)
	} else {
		w.u16(tpm2.AlgNull)
	}
	w.u16(tpm2.ECCNistP256)
	w.u16(tpm2.AlgNull) // KDF
	return w.bytes()
}

// public2B marshals a full TPMT_PUBLIC: u16 type, u16 nameAlg, u32 attrs,
// tpm2b(authPolicy), then the per-type params and unique area.
func public2B(typ, nameAlg uint16, attrs uint32, paramsAndUnique []byte) []byte {
	var w bbuf
	w.u16(typ)
	w.u16(nameAlg)
	w.u32(attrs)
	w.tpm2b(nil) // authPolicy
	w.raw(paramsAndUnique)
	return w.bytes()
}

// signingKeyPublic builds an ECDSA P-256 signing public template with an
// all-zero unique (which the SDK replaces with the generated key).
func signingKeyPublic() []byte {
	zero := make([]byte, 32)
	var u bbuf
	u.tpm2b(zero)
	u.tpm2b(zero)
	uniq := u.bytes()
	return public2B(tpm2.AlgECC, tpm2.AlgSHA256,
		tpm2.ObjFixedTPM|tpm2.ObjFixedParent|tpm2.ObjSensitiveDataOrigin|tpm2.ObjUserWithAuth|tpm2.ObjSign,
		append(eccParams(symDef(tpm2.AlgNull, 0, 0), tpm2.AlgECDSA), uniq...))
}

// storageKeyPublic builds an AES-128-CFB storage (restricted/decrypt) public
// template with an all-zero unique.
func storageKeyPublic() []byte {
	zero := make([]byte, 32)
	var u bbuf
	u.tpm2b(zero)
	u.tpm2b(zero)
	uniq := u.bytes()
	return public2B(tpm2.AlgECC, tpm2.AlgSHA256,
		tpm2.ObjFixedTPM|tpm2.ObjFixedParent|tpm2.ObjSensitiveDataOrigin|tpm2.ObjUserWithAuth|
			tpm2.ObjRestricted|tpm2.ObjDecrypt|tpm2.ObjNoDA,
		append(eccParams(symDef(tpm2.AlgAES, 128, tpm2.AlgCFB), tpm2.AlgNull), uniq...))
}

// createPrimary runs TPM2_CreatePrimary under the given hierarchy and returns
// the new transient object's handle.
func createPrimary(tpm *tpm2.TPM, hierarchy uint32, pub []byte) (uint32, error) {
	var inner bbuf
	inner.tpm2b(nil) // userAuth
	inner.tpm2b(nil) // data
	var p bbuf
	p.tpm2b(inner.bytes())
	p.tpm2b(pub)
	p.tpm2b(nil)
	p.u32(0)
	out, err := exec(tpm, buildHierCmd(tpm2.CCCreatePrimary, hierarchy, p.bytes()))
	if err != nil {
		return 0, err
	}
	// authResponse: u32(handle) then u32(size)+params.
	return binary.BigEndian.Uint32(out[0:4]), nil
}

// createAndLoadKey runs TPM2_Create under parent and loads the result,
// returning the new transient object's handle.
func createAndLoadKey(tpm *tpm2.TPM, parent uint32, pub []byte) (uint32, error) {
	var inner bbuf
	inner.tpm2b(nil) // userAuth
	inner.tpm2b(nil) // data
	var p bbuf
	p.tpm2b(inner.bytes())
	p.tpm2b(pub)
	p.tpm2b(nil)
	p.u32(0)
	// TPM2_Create response (no response handle): u32(size) + tpm2b(inPrivate)
	// + tpm2b(public).
	out, err := exec(tpm, buildHierCmd(tpm2.CCCreate, parent, p.bytes()))
	if err != nil {
		return 0, err
	}
	r := newReader(out)
	_ = r.u32() // parameterSize
	priv := r.tpm2b()
	pubOut := r.tpm2b()
	if r.err != nil {
		return 0, fmt.Errorf("parse Create: %w", r.err)
	}
	return loadTransient(tpm, parent, priv, pubOut)
}

// loadTransient runs TPM2_Load under parent and returns the object handle.
func loadTransient(tpm *tpm2.TPM, parent uint32, priv, pub []byte) (uint32, error) {
	var l bbuf
	l.tpm2b(priv)
	l.tpm2b(pub)
	out, err := exec(tpm, buildHierCmd(tpm2.CCLoad, parent, l.bytes()))
	if err != nil {
		return 0, err
	}
	// authResponse: u32(handle) then u32(size)+params.
	return binary.BigEndian.Uint32(out[0:4]), nil
}

func hashSeqStart(tpm *tpm2.TPM, hashAlg uint16) (uint32, error) {
	var p bbuf
	p.tpm2b(nil) // auth
	p.u16(hashAlg)
	out, err := exec(tpm, buildCmd(stNoSession, tpm2.CCHashSequenceStart, p.bytes()))
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(out[0:4]), nil
}

func seqUpdate(tpm *tpm2.TPM, h uint32, data []byte) error {
	var p bbuf
	p.tpm2b(data)
	_, err := exec(tpm, buildHierCmd(tpm2.CCSequenceUpdate, h, p.bytes()))
	return err
}

func nvDefineSpace(tpm *tpm2.TPM) error {
	var pub bbuf
	pub.u32(htNVIndex + 1)
	pub.u16(tpm2.AlgSHA256)
	pub.u32(0) // attributes: ORDINARY (no auth)
	pub.tpm2b(nil)
	pub.u16(0)
	var p bbuf
	p.tpm2b(nil)
	p.tpm2b(pub.bytes())
	_, err := exec(tpm, buildHierCmd(tpm2.CCNVDefineSpace, tpm2.RHOwner, p.bytes()))
	return err
}

// reader is a minimal big-endian parser for response parameter areas.
type reader struct {
	b   []byte
	i   int
	err error
}

func newReader(p []byte) *reader { return &reader{b: p} }

func (r *reader) u8() byte {
	if r.err != nil {
		return 0
	}
	if r.i+1 > len(r.b) {
		r.err = fmt.Errorf("short u8 at %d", r.i)
		return 0
	}
	v := r.b[r.i]
	r.i++
	return v
}

func (r *reader) u16() uint16 {
	if r.err != nil {
		return 0
	}
	if r.i+2 > len(r.b) {
		r.err = fmt.Errorf("short u16 at %d", r.i)
		return 0
	}
	v := binary.BigEndian.Uint16(r.b[r.i:])
	r.i += 2
	return v
}

func (r *reader) u32() uint32 {
	if r.err != nil {
		return 0
	}
	if r.i+4 > len(r.b) {
		r.err = fmt.Errorf("short u32 at %d", r.i)
		return 0
	}
	v := binary.BigEndian.Uint32(r.b[r.i:])
	r.i += 4
	return v
}

func (r *reader) tpm2b() []byte {
	n := r.u16()
	return r.bytes(int(n))
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if r.i+n > len(r.b) {
		r.err = fmt.Errorf("short %d bytes at %d (have %d)", n, r.i, len(r.b)-r.i)
		return nil
	}
	out := r.b[r.i : r.i+n]
	r.i += n
	return out
}

func writeFixture(dir, name string, tpm *tpm2.TPM) error {
	s, err := tpm.StateBlob()
	if err != nil {
		return fmt.Errorf("%s StateBlob: %w", name, err)
	}
	v, err := tpm.VolatileBlob()
	if err != nil {
		return fmt.Errorf("%s VolatileBlob: %w", name, err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".state.json"), s, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name+".volatile.json"), v, 0o644)
}

func doStartup(tpm *tpm2.TPM) error {
	su := make([]byte, 2)
	binary.BigEndian.PutUint16(su, tpm2.SUClear)
	_, err := exec(tpm, buildCmd(stNoSession, tpm2.CCStartup, su))
	return err
}

func main() {
	dir := "../"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fatal(err)
	}

	// fresh: never started up.
	{
		tpm := tpm2.New()
		if err := writeFixture(dir, "fresh", tpm); err != nil {
			fatal(err)
		}
		fmt.Println("wrote fresh (no Startup)")
	}

	// poststartup: started up, no sessions/keys/sequences.
	{
		tpm := tpm2.New()
		if err := doStartup(tpm); err != nil {
			fatal(err)
		}
		if err := writeFixture(dir, "poststartup", tpm); err != nil {
			fatal(err)
		}
		fmt.Println("wrote poststartup")
	}

	// rich: the full state.
	{
		tpm := tpm2.New()
		if err := doStartup(tpm); err != nil {
			fatal(err)
		}

		digest := make([]byte, 32)
		for i := range digest {
			digest[i] = 0xAB
		}
		if err := extendPCR(tpm, 0, digest); err != nil {
			fatal(err)
		}
		if err := extendPCR(tpm, 7, digest); err != nil {
			fatal(err)
		}

		if _, err := startSession(tpm, seHMAC, tpm2.AlgSHA256); err != nil {
			fatal(err)
		}
		if _, err := startSession(tpm, sePolicy, tpm2.AlgSHA256); err != nil {
			fatal(err)
		}

		// A transient signing key: an SRK under RH_OWNER, then a child
		// signing key created under it and loaded (both transient).
		srk, err := createPrimary(tpm, tpm2.RHOwner, storageKeyPublic())
		if err != nil {
			fatal(err)
		}
		if _, err := createAndLoadKey(tpm, srk, signingKeyPublic()); err != nil {
			fatal(err)
		}

		if err := nvDefineSpace(tpm); err != nil {
			fatal(err)
		}

		seqH, err := hashSeqStart(tpm, tpm2.AlgSHA256)
		if err != nil {
			fatal(err)
		}
		if err := seqUpdate(tpm, seqH, []byte{0x11, 0x22}); err != nil {
			fatal(err)
		}

		if err := writeFixture(dir, "rich", tpm); err != nil {
			fatal(err)
		}
		fmt.Println("wrote rich")

		// Print the expected SHA256 PCR digests for reference: extend(0xAB*32)
		// from the all-zero start gives H(zero || 0xAB*32).
		h := sha256.New()
		h.Write(make([]byte, 32))
		h.Write(digest)
		fmt.Printf("expected PCR0/PCR7 SHA256 = %x\n", h.Sum(nil))
	}

	fmt.Printf("fixtures written to %s\n", dir)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "gen:", err)
	os.Exit(1)
}

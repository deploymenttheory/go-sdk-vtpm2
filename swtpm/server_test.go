// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Deployment Theory.

package swtpm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeDevice is the minimal Device: it records every call, echoes Execute
// input, and serves state blobs from its fields.
type fakeDevice struct {
	initN   int32
	initRes int32 // 1 if the last Init call was InitResume
	execN   int32
	loc     byte
	locN    int32

	permBlob []byte
	volBlob  []byte
	loadPerm []byte
	loadVol  []byte

	permErr     error
	volErr      error
	loadPermErr error
	loadVolErr  error

	execPanic error
}

func (d *fakeDevice) Execute(cmd []byte) []byte {
	if d.execPanic != nil {
		panic(d.execPanic.Error())
	}
	atomic.AddInt32(&d.execN, 1)
	return cmd
}
func (d *fakeDevice) Init(del bool) {
	atomic.StoreInt32(&d.initN, atomic.LoadInt32(&d.initN)+1)
	atomic.StoreInt32(&d.initRes, 0)
	_ = del
}
func (d *fakeDevice) InitResume() {
	atomic.StoreInt32(&d.initN, atomic.LoadInt32(&d.initN)+1)
	atomic.StoreInt32(&d.initRes, 1)
}
func (d *fakeDevice) SetLocality(loc byte) {
	d.loc = loc
	d.locN++
}
func (d *fakeDevice) StateBlob() ([]byte, error) {
	return d.permBlob, d.permErr
}
func (d *fakeDevice) LoadStateBlob(b []byte) error {
	d.loadPerm = append([]byte(nil), b...)
	return d.loadPermErr
}
func (d *fakeDevice) VolatileBlob() ([]byte, error) {
	return d.volBlob, d.volErr
}
func (d *fakeDevice) LoadVolatileBlob(b []byte) error {
	d.loadVol = append([]byte(nil), b...)
	return d.loadVolErr
}

func (d *fakeDevice) initSnapshot() (n int, resume bool) {
	return int(atomic.LoadInt32(&d.initN)), atomic.LoadInt32(&d.initRes) == 1
}

type testServer struct {
	t    *testing.T
	dev  *fakeDevice
	srv  *Server
	path string
}

func startServer(t *testing.T, dev *fakeDevice) *testServer {
	t.Helper()
	// t.TempDir() bakes the (long) test name into the path, which can push
	// the unix socket path past macOS's 104-byte sun_path limit; use a short
	// dir.
	dir, err := os.MkdirTemp("", "vtpm-swtpm-")
	if err != nil {
		t.Fatalf("mkdir temp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "ctl.sock")
	srv := NewServer(path, dev, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return &testServer{t: t, dev: dev, srv: srv, path: path}
}

func (ts *testServer) dialCtl() *net.UnixConn {
	ts.t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: ts.path, Net: "unix"})
	if err != nil {
		ts.t.Fatalf("dial control: %v", err)
	}
	return conn
}

func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func ctrlFrame(cmd uint32, body []byte) []byte { return append(u32(cmd), body...) }

// dataCmd builds a TPM 2.0 data frame whose total length is exactly size
// bytes: tag(2) + size(4) + (size-6) body bytes. The size field must equal the
// full frame length (header included), matching how readTPMCommand parses it.
func dataCmd(size int) []byte {
	if size < tpmCmdHeaderLen {
		panic("dataCmd size too small")
	}
	b := []byte{0x80, 0x01}
	b = append(b, u32(uint32(size))...)
	for i := 6; i < size; i++ {
		b = append(b, byte(i))
	}
	return b
}

func writeAll(t *testing.T, conn net.Conn, b []byte) {
	t.Helper()
	for len(b) > 0 {
		n, err := conn.Write(b)
		t.Helper()
		if err != nil {
			t.Fatalf("write: %v", err)
		}
		b = b[n:]
	}
}

func readN(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	return b
}

func readCtrlResult(t *testing.T, r io.Reader) {
	t.Helper()
	rc := binary.BigEndian.Uint32(readN(t, r, 4))
	if rc != ptmSuccess {
		t.Fatalf("expected ptmSuccess, got 0x%x", rc)
	}
}

// rawFD returns the underlying fd number of a unix conn without dup'ing.
func rawFD(t *testing.T, c *net.UnixConn) int {
	t.Helper()
	sc, err := c.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var fd int
	err = sc.Control(func(f uintptr) { fd = int(f) })
	if err != nil {
		t.Fatalf("Control: %v", err)
	}
	return fd
}

// makeSocketpair creates a connected pair of unix sockets. The caller sends
// peer's fd to the server as the data channel and talks to the server over
// client. Both ends are closed at test end.
func makeSocketpair(t *testing.T) (client, peer *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	c1, err := net.FileConn(os.NewFile(uintptr(fds[0]), "client"))
	_ = syscall.Close(fds[0])
	if err != nil {
		t.Fatalf("FileConn client: %v", err)
	}
	c2, err := net.FileConn(os.NewFile(uintptr(fds[1]), "peer"))
	_ = syscall.Close(fds[1])
	if err != nil {
		t.Fatalf("FileConn peer: %v", err)
	}
	client, ok1 := c1.(*net.UnixConn)
	peer, ok2 := c2.(*net.UnixConn)
	if !ok1 || !ok2 {
		t.Fatalf("FileConn did not yield *net.UnixConn")
	}
	t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })
	return client, peer
}

// sendDataFD sends the SET_DATAFD command and the data-channel fd in a single
// sendmsg — the SCM_RIGHTS travels with the command header, exactly as QEMU
// sends it.
func sendDataFD(t *testing.T, ctrl *net.UnixConn, peer *net.UnixConn) {
	t.Helper()
	oob := syscall.UnixRights(rawFD(t, peer))
	if _, _, err := ctrl.WriteMsgUnix(u32(cmdSetDataFD), oob, nil); err != nil {
		t.Fatalf("SET_DATAFD write: %v", err)
	}
	readCtrlResult(t, ctrl)
}

func settle(d time.Duration) { time.Sleep(d) }

// TestSplitAndMergedRequests verifies the self-delimiting parser: a request
// split across writes is handled, and two requests merged into one write are
// both served in order.
func TestSplitAndMergedRequests(t *testing.T) {
	dev := &fakeDevice{}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	capFrame := ctrlFrame(cmdGetCapability, nil)
	writeAll(t, ctrl, capFrame[:3])
	settle(10 * time.Millisecond)
	writeAll(t, ctrl, capFrame[3:4])
	settle(10 * time.Millisecond)
	writeAll(t, ctrl, capFrame[4:])
	readCtrlResult(t, ctrl)
	_ = readN(t, ctrl, 4) // caps

	initFrame := ctrlFrame(cmdInit, u32(0))
	writeAll(t, ctrl, append(append([]byte{}, capFrame...), initFrame...))
	readCtrlResult(t, ctrl)
	_ = readN(t, ctrl, 4) // caps
	readCtrlResult(t, ctrl)
	if n, resume := dev.initSnapshot(); n != 1 || resume {
		t.Fatalf("expected 1 cold-start INIT, got n=%d resume=%v", n, resume)
	}
}

// TestStartSequence verifies STOP -> SET_BUFFERSIZE -> INIT(0) all succeed.
func TestStartSequence(t *testing.T) {
	dev := &fakeDevice{}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	writeAll(t, ctrl, ctrlFrame(cmdStop, nil))
	readCtrlResult(t, ctrl)

	writeAll(t, ctrl, ctrlFrame(cmdSetBufferSize, u32(tpmBufferSize)))
	readCtrlResult(t, ctrl)
	_ = readN(t, ctrl, 12) // size + min + max

	writeAll(t, ctrl, ctrlFrame(cmdInit, u32(0)))
	readCtrlResult(t, ctrl)

	if n, resume := dev.initSnapshot(); n != 1 || resume {
		t.Fatalf("expected one cold-start INIT, got n=%d resume=%v", n, resume)
	}
}

// TestDataChannelExecutesCommand verifies a data-channel command round-trips
// after SET_DATAFD.
func TestDataChannelExecutesCommand(t *testing.T) {
	dev := &fakeDevice{}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	client, peer := makeSocketpair(t)
	sendDataFD(t, ctrl, peer)
	settle(20 * time.Millisecond)

	writeAll(t, client, dataCmd(24))
	resp := readN(t, client, 24)
	if !bytes.Equal(resp, dataCmd(24)) {
		t.Fatalf("data channel did not echo the command")
	}
}

// TestGetStateBlob checks the three blob types over a real socket: PERMANENT
// and VOLATILE return their whole content in a single response, SAVESTATE is
// empty, an unknown type fails, and a non-zero offset fails.
func TestGetStateBlob(t *testing.T) {
	dev := &fakeDevice{permBlob: bytes.Repeat([]byte{0x11}, 512), volBlob: bytes.Repeat([]byte{0x22}, 1024)}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	for _, tc := range []struct {
		name     string
		typ      uint32
		wantBody []byte
		fail     bool
	}{
		{"permanent", blobPermanent, dev.permBlob, false},
		{"volatile", blobVolatile, dev.volBlob, false},
		{"savestate", blobSaveState, nil, false},
		{"unknown", 99, nil, true},
	} {
		writeAll(t, ctrl, ctrlFrame(cmdGetStateBlob, append(append(u32(1), u32(tc.typ)...), u32(0)...)))
		resp := readN(t, ctrl, 4) // result
		rc := binary.BigEndian.Uint32(resp)
		if tc.fail {
			if rc == ptmSuccess {
				t.Fatalf("%s: expected failure, got success", tc.name)
			}
			ctrl = ts.dialCtl() // the connection is closed on failure
			continue
		}
		if rc != ptmSuccess {
			t.Fatalf("%s: result 0x%x", tc.name, rc)
		}
		_ = readN(t, ctrl, 4) // state_flags
		totlen := binary.BigEndian.Uint32(readN(t, ctrl, 4))
		length := binary.BigEndian.Uint32(readN(t, ctrl, 4))
		if int(totlen) != len(tc.wantBody) || int(length) != len(tc.wantBody) {
			t.Fatalf("%s: totlen %d, length %d, want %d", tc.name, totlen, length, len(tc.wantBody))
		}
		var body []byte
		if length > 0 {
			body = readN(t, ctrl, int(length))
		}
		if !bytes.Equal(body, tc.wantBody) {
			t.Fatalf("%s: body mismatch", tc.name)
		}
	}

	// A non-zero offset fails.
	writeAll(t, ctrl, ctrlFrame(cmdGetStateBlob, append(append(u32(1), u32(blobPermanent)...), u32(1)...)))
	buf := make([]byte, 4)
	if _, err := ctrl.Read(buf); err != nil {
		t.Fatalf("offset: read result: %v", err)
	}
	if rc := binary.BigEndian.Uint32(buf); rc == ptmSuccess {
		t.Fatal("offset: expected failure")
	}
}

// TestSetStateBlobTwoWrites verifies QEMU's framing: the 12-byte header and
// the state body are two separate writes, and the loaded blob is exactly what
// was sent.
func TestSetStateBlobTwoWrites(t *testing.T) {
	dev := &fakeDevice{}
	const blobSize = 100 * 1024
	body := make([]byte, blobSize)
	for i := range body {
		body[i] = byte((i * 31) % 256)
	}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	header := append(append(u32(0), u32(blobPermanent)...), u32(uint32(blobSize))...)
	writeAll(t, ctrl, ctrlFrame(cmdSetStateBlob, header))
	settle(10 * time.Millisecond)
	writeAll(t, ctrl, body) // separate write
	readCtrlResult(t, ctrl)

	if len(dev.loadPerm) != blobSize || !bytes.Equal(dev.loadPerm, body) {
		t.Fatalf("LoadStateBlob got %d bytes, want %d", len(dev.loadPerm), blobSize)
	}
}

// TestInitResumeMode verifies SET_STATEBLOB(VOLATILE)+INIT -> InitResume and a
// bare INIT -> Init(false).
func TestInitResumeMode(t *testing.T) {
	dev := &fakeDevice{}
	dev.volBlob = []byte("vol-state")
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	header := append(append(u32(0), u32(blobVolatile)...), u32(uint32(len(dev.volBlob)))...)
	writeAll(t, ctrl, ctrlFrame(cmdSetStateBlob, header))
	writeAll(t, ctrl, dev.volBlob)
	readCtrlResult(t, ctrl)

	writeAll(t, ctrl, ctrlFrame(cmdInit, u32(ptmInitFlagDeleteVolatile)))
	readCtrlResult(t, ctrl)
	if n, resume := dev.initSnapshot(); n != 1 || !resume {
		t.Fatalf("after volatile load expected InitResume, got n=%d resume=%v", n, resume)
	}

	writeAll(t, ctrl, ctrlFrame(cmdInit, u32(0)))
	readCtrlResult(t, ctrl)
	if n, resume := dev.initSnapshot(); n != 2 || resume {
		t.Fatalf("bare INIT expected Init(false), got n=%d resume=%v", n, resume)
	}
}

// TestDataPausedUntilInit verifies that after STOP a data-channel command is
// not executed until INIT.
func TestDataPausedUntilInit(t *testing.T) {
	dev := &fakeDevice{}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	client, peer := makeSocketpair(t)
	sendDataFD(t, ctrl, peer)
	settle(20 * time.Millisecond)

	writeAll(t, ctrl, ctrlFrame(cmdStop, nil))
	readCtrlResult(t, ctrl)

	// A command sent while paused must wait for INIT.
	writeAll(t, client, dataCmd(24))
	settle(60 * time.Millisecond)
	if atomic.LoadInt32(&dev.execN) != 0 {
		t.Fatalf("command executed while paused (execN=%d)", dev.execN)
	}

	writeAll(t, ctrl, ctrlFrame(cmdInit, u32(0)))
	readCtrlResult(t, ctrl)
	_ = readN(t, client, 24)
	if atomic.LoadInt32(&dev.execN) != 1 {
		t.Fatalf("expected 1 Execute after INIT, got %d", dev.execN)
	}
}

// TestExecutePanicDoesNotKillServer verifies a panic in Execute is recovered
// and a subsequent data channel still works.
func TestExecutePanicDoesNotKillServer(t *testing.T) {
	dev := &fakeDevice{}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	client, peer := makeSocketpair(t)
	sendDataFD(t, ctrl, peer)
	settle(20 * time.Millisecond)

	dev.execPanic = errors.New("boom")
	writeAll(t, client, dataCmd(24))
	// The data channel closes after the panic; let it settle.
	settle(60 * time.Millisecond)
	dev.execPanic = nil
	client.Close()

	// A fresh data channel must still work.
	client2, peer2 := makeSocketpair(t)
	sendDataFD(t, ctrl, peer2)
	settle(20 * time.Millisecond)
	writeAll(t, client2, dataCmd(24))
	if resp := readN(t, client2, 24); len(resp) != 24 {
		t.Fatalf("server did not recover: short response")
	}
}

// TestSetLocality verifies the locality is forwarded to the device.
func TestSetLocality(t *testing.T) {
	dev := &fakeDevice{}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	// QEMU sends ptm_loc as a 4-byte struct whose first byte is the locality.
	writeAll(t, ctrl, ctrlFrame(cmdSetLocality, []byte{2, 0, 0, 0}))
	readCtrlResult(t, ctrl)
	if dev.locN != 1 || dev.loc != 2 {
		t.Fatalf("SetLocality: n=%d loc=%d", dev.locN, dev.loc)
	}
}

// TestGetInfo verifies the GET_INFO response shape: result + totlength +
// length + the JSON document, with totlength == length (single chunk).
func TestGetInfo(t *testing.T) {
	dev := &fakeDevice{}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	writeAll(t, ctrl, ctrlFrame(cmdGetInfo, make([]byte, 16)))
	readCtrlResult(t, ctrl)
	tot := binary.BigEndian.Uint32(readN(t, ctrl, 4))
	length := binary.BigEndian.Uint32(readN(t, ctrl, 4))
	if tot != length {
		t.Fatalf("tot %d != length %d", tot, length)
	}
	doc := readN(t, ctrl, int(length))
	if !bytes.Contains(doc, []byte(`"family":"2.0"`)) {
		t.Fatalf("unexpected GET_INFO document: %s", doc)
	}
}

// TestReadTPMCommand verifies the data-channel frame parser.
func TestReadTPMCommand(t *testing.T) {
	got, err := readTPMCommand(bytes.NewReader(dataCmd(24)))
	if err != nil || !bytes.Equal(got, dataCmd(24)) {
		t.Fatalf("readTPMCommand = (%x, %v)", got, err)
	}

	bad := dataCmd(24)
	binary.BigEndian.PutUint32(bad[2:6], 4) // < header
	if _, err := readTPMCommand(bytes.NewReader(bad)); err == nil {
		t.Fatal("expected error for undersized command")
	}
	tooBig := dataCmd(24)
	binary.BigEndian.PutUint32(tooBig[2:6], maxTPMFrame+1)
	if _, err := readTPMCommand(bytes.NewReader(tooBig)); err == nil {
		t.Fatal("expected error for oversized command")
	}
}

// TestHandleSetDataFDNoFD checks that SET_DATAFD without an ancillary fd
// fails the connection cleanly.
func TestHandleSetDataFDNoFD(t *testing.T) {
	dev := &fakeDevice{}
	s := NewServer("", dev, nil)
	resp, fd, closeConn := s.handleControl(nil, cmdSetDataFD, nil, nil)
	if fd != -1 {
		t.Fatalf("fd = %d, want -1", fd)
	}
	if rc := binary.BigEndian.Uint32(resp); rc == ptmSuccess {
		t.Fatal("SET_DATAFD without an fd should fail")
	}
	if !closeConn {
		t.Fatal("SET_DATAFD without an fd should close the connection")
	}
}

// TestHandleUnknownCommand checks the parser's failure mode for an
// unrecognized command code.
func TestHandleUnknownCommand(t *testing.T) {
	dev := &fakeDevice{}
	s := NewServer("", dev, nil)
	resp, _, closeConn := s.handleControl(nil, 0xDEAD, nil, nil)
	if rc := binary.BigEndian.Uint32(resp); rc == ptmSuccess {
		t.Fatal("unknown command should not succeed")
	}
	if !closeConn {
		t.Fatal("unknown command should close the connection")
	}
}

// TestCapabilitySuperset verifies the advertised capabilities include every
// bit QEMU's TPM 2.0 requirement plus the state-blob pair that live
// migration needs.
func TestCapabilitySuperset(t *testing.T) {
	dev := &fakeDevice{}
	ts := startServer(t, dev)
	ctrl := ts.dialCtl()
	defer ctrl.Close()

	writeAll(t, ctrl, ctrlFrame(cmdGetCapability, nil))
	readCtrlResult(t, ctrl)
	caps := binary.BigEndian.Uint32(readN(t, ctrl, 4))

	const required = capInit | capShutdown | capGetTPMEstablished | capSetLocality |
		capResetTPMEstablished | capSetDataFD | capStop | capSetBufferSize
	if caps&required != required {
		t.Fatalf("caps 0x%x missing required 0x%x", caps, required)
	}
	if caps&(capGetStateBlob|capSetStateBlob) != (capGetStateBlob | capSetStateBlob) {
		t.Fatalf("caps 0x%x missing state-blob bits", caps)
	}
}

// TestServerStartClose is a smoke test of Start/Close: the socket appears,
// answers one command, and is removed on Close.
func TestServerStartClose(t *testing.T) {
	dir, err := os.MkdirTemp("", "vtpm-swtpm-close-")
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	defer os.RemoveAll(dir)
	ctrl := filepath.Join(dir, "ctl.sock")
	dev := &fakeDevice{}
	s := NewServer(ctrl, dev, nil)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: ctrl, Net: "unix"})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	writeAll(t, conn, ctrlFrame(cmdGetCapability, nil))
	readCtrlResult(t, conn)
	_ = readN(t, conn, 4)
	conn.Close()

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(ctrl); !os.IsNotExist(err) {
		t.Fatalf("socket file should be removed, stat err = %v", err)
	}
}

// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Deployment Theory.

package swtpm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
)

// Device is the TPM the server drives. *tpm2.TPM satisfies it. The state-blob
// methods back the live-migration lifecycle: QEMU pulls PERMANENT, VOLATILE and
// SAVESTATE blobs from the source (StateBlob / VolatileBlob) and pushes them to
// the receiver (LoadStateBlob / LoadVolatileBlob) before a post-migration INIT.
type Device interface {
	// Execute processes one raw TPM 2.0 command blob and returns the response.
	Execute(cmd []byte) []byte
	// Init (re)initializes the TPM at the hardware level (swtpm CMD_INIT).
	// deleteVolatile mirrors PTM_INIT_FLAG_DELETE_VOLATILE; the server ignores
	// the flag and always passes false (a resume is a separate, deliberate
	// decision via InitResume).
	Init(deleteVolatile bool)
	// InitResume performs the post-migration (re)initialization: when a state
	// blob has just been loaded it must NOT touch the loaded state. The server
	// calls this (instead of Init) after a CMD_SET_STATEBLOB of any blob type.
	InitResume()
	// SetLocality receives the command locality from CMD_SET_LOCALITY.
	SetLocality(loc byte)
	// StateBlob returns the permanent TPM state blob.
	StateBlob() ([]byte, error)
	// LoadStateBlob loads a permanent state blob.
	LoadStateBlob(blob []byte) error
	// VolatileBlob returns the volatile TPM state blob.
	VolatileBlob() ([]byte, error)
	// LoadVolatileBlob loads a volatile state blob.
	LoadVolatileBlob(blob []byte) error
}

// Server hosts the swtpm control + data channels on a Unix control socket. QEMU
// connects its tpm-emulator backend to that socket and passes the data-channel
// fd over it. The zero value is unusable; build one with NewServer.
type Server struct {
	ctrlPath string
	dev      Device
	// onPersist, if set, is invoked when the guest asks the TPM to persist
	// volatile state (CMD_STORE_VOLATILE / CMD_SHUTDOWN).
	onPersist func()

	mu       sync.Mutex
	ln       *net.UnixListener
	conns    map[*net.UnixConn]struct{}
	dataConn net.Conn
	closed   bool

	// Data-channel pause state (CMD_STOP ... CMD_INIT). dataPaused is the
	// canonical flag guarded by pauseMu; unpause is a non-nil channel while
	// paused that is closed by the next INIT, waking a parked data-channel
	// goroutine.
	pauseMu    sync.Mutex
	dataPaused bool
	unpause    chan struct{}

	// dataInFlight tracks the data-channel command that is currently
	// executing (at most one), so CMD_STOP can wait it out before the
	// state-blob transfer reads a consistent view.
	dataInFlight sync.WaitGroup

	// volatileLoaded remembers that a CMD_SET_STATEBLOB delivered a state
	// blob, so the next INIT runs in resume mode (InitResume, not Init).
	volatileLoaded atomic.Bool
}

// NewServer returns a server that will host dev on ctrlPath. onPersist may be
// nil. Call Start to begin listening.
func NewServer(ctrlPath string, dev Device, onPersist func()) *Server {
	return &Server{
		ctrlPath:  ctrlPath,
		dev:       dev,
		onPersist: onPersist,
		conns:     make(map[*net.UnixConn]struct{}),
	}
}

// Start binds the control socket and serves connections in the background. It
// returns once the socket is listening (so a caller can launch QEMU against it).
func (s *Server) Start() error {
	_ = os.Remove(s.ctrlPath) // clear a stale socket from a prior run
	addr := &net.UnixAddr{Name: s.ctrlPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return fmt.Errorf("swtpm: listen %s: %w", s.ctrlPath, err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	go s.acceptLoop(ln)
	return nil
}

// Close stops listening, drops all connections, and removes the socket file.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	dataConn := s.dataConn
	s.dataConn = nil
	conns := make([]*net.UnixConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = make(map[*net.UnixConn]struct{})
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if dataConn != nil {
		_ = dataConn.Close()
	}
	_ = os.Remove(s.ctrlPath)
	return nil
}

func (s *Server) acceptLoop(ln *net.UnixListener) {
	defer func() {
		// A panic in the accept loop must not take the process down; the
		// listener is already owned by us, so returning is enough.
		recover()
	}()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return // listener closed
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.serveControl(conn)
	}
}

// serveControl reads the control stream for one connection until it is closed.
// The control channel is a Unix stream socket: write boundaries are not
// preserved, one read may deliver part of a request or several requests at
// once, and the kernel reassembles the stream. The parser exploits the
// protocol's self-delimiting frames — a 4-byte big-endian command code
// followed by that command's fixed-size body (or, for CMD_SET_STATEBLOB, a
// 12-byte header plus a length-delimited body) — by reading exactly one frame
// per command, so a read never consumes bytes that belong to the next frame.
// Every header read is a ReadMsgUnix with oob space so a CMD_SET_DATAFD —
// whenever it arrives — delivers its data-channel fd via SCM_RIGHTS.
func (s *Server) serveControl(conn *net.UnixConn) {
	defer func() {
		// Recover a panic in this connection's loop so one bad client cannot
		// kill the process; just drop the connection.
		recover()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	oob := make([]byte, 256)
	for {
		hdr := make([]byte, 4)
		n, oobn, _, _, err := conn.ReadMsgUnix(hdr, oob)
		if err != nil {
			return
		}
		if n < len(hdr) {
			// A partial header (the stream does not preserve message
			// boundaries); top it up.
			if _, err := io.ReadFull(conn, hdr[n:]); err != nil {
				return
			}
		}

		cmd := binary.BigEndian.Uint32(hdr)
		bodySize := cmdBodySize(cmd)
		if bodySize < 0 {
			// Unknown command: the body size is unknown, so the stream cannot
			// be re-synchronized. Answer the failure and close.
			s.writeControl(conn, resResult(ptmBadInput))
			return
		}

		var body []byte
		if bodySize > 0 {
			body = make([]byte, bodySize)
			if _, err := io.ReadFull(conn, body); err != nil {
				return
			}
		}

		resp, dataFD, closeConn := s.handleControl(conn, cmd, body, oob[:oobn])
		if !s.writeControl(conn, resp) {
			return
		}
		if dataFD >= 0 {
			s.startDataChannel(dataFD)
		}
		if closeConn {
			return
		}
	}
}

// writeControl writes a control response and reports whether the connection is
// still usable.
func (s *Server) writeControl(conn *net.UnixConn, resp []byte) bool {
	if _, err := conn.Write(resp); err != nil {
		return false
	}
	return true
}

// handleControl builds the response for one control command on conn. It
// returns the data-channel fd to adopt (or -1) and whether the connection must
// be closed afterwards (malformed request).
func (s *Server) handleControl(conn *net.UnixConn, cmd uint32, body, oob []byte) (resp []byte, fd int, closeConn bool) {
	fd = -1
	switch cmd {
	case cmdGetCapability:
		return resCapability(), -1, false

	case cmdInit:
		_ = binary.BigEndian.Uint32(body) // init_flags; DELETE_VOLATILE is ignored
		// A state blob loaded by CMD_SET_STATEBLOB means QEMU restored a
		// migrated state: keep it and resume instead of resetting.
		resume := s.volatileLoaded.Swap(false)
		s.unpauseData()
		if resume {
			s.dev.InitResume()
		} else {
			s.dev.Init(false)
		}
		return resResult(ptmSuccess), -1, false

	case cmdCancelTPMCmd:
		// Acknowledge a cancel of the in-flight data-channel command. The
		// processor does not run commands concurrently, so a cancel is a no-op.
		return resResult(ptmSuccess), -1, false

	case cmdShutdown, cmdStoreVolatile:
		if s.onPersist != nil {
			s.onPersist()
		}
		return resResult(ptmSuccess), -1, false

	case cmdGetTPMEstablished:
		return resEstablished(false), -1, false

	case cmdSetLocality:
		s.dev.SetLocality(body[0])
		return resResult(ptmSuccess), -1, false

	case cmdResetTPMEstablished:
		return resResult(ptmSuccess), -1, false

	case cmdStop:
		// Wait for the in-flight data-channel command (if any) to finish, then
		// freeze the data channel until the next INIT. A second STOP (QEMU
		// migration) returns immediately.
		s.dataInFlight.Wait()
		s.pauseData()
		return resResult(ptmSuccess), -1, false

	case cmdGetConfig:
		return resConfig(), -1, false

	case cmdSetBufferSize:
		return resBufferSize(), -1, false

	case cmdGetInfo:
		return resInfo(), -1, false

	case cmdGetStateBlob:
		return s.handleGetStateBlob(body)

	case cmdSetStateBlob:
		return s.readSetStateBlob(conn, body)

	case cmdSetDataFD:
		got, err := extractFD(oob)
		if err != nil {
			return resResult(ptmBadInput), -1, true
		}
		return resResult(ptmSuccess), got, false

	default:
		return resResult(ptmBadInput), -1, true
	}
}

// pauseData puts the data channel into the STOP state: new TPM commands are not
// executed until the next INIT. Re-pausing is a no-op.
func (s *Server) pauseData() {
	s.pauseMu.Lock()
	s.dataPaused = true
	if s.unpause == nil {
		s.unpause = make(chan struct{})
	}
	s.pauseMu.Unlock()
}

// unpauseData resumes the data channel (INIT) and wakes a goroutine parked in
// waitPaused.
func (s *Server) unpauseData() {
	s.pauseMu.Lock()
	s.dataPaused = false
	if s.unpause != nil {
		close(s.unpause)
		s.unpause = nil
	}
	s.pauseMu.Unlock()
}

// isPaused reports whether the data channel is paused by CMD_STOP.
func (s *Server) isPaused() bool {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	return s.dataPaused
}

// handleGetStateBlob serves CMD_GET_STATEBLOB. Request body: state_flags u32,
// type u32, offset u32. The whole blob is returned in a single response (QEMU
// requires totlength == length and does not re-request chunks); an empty blob
// (totlength 0) is valid.
func (s *Server) handleGetStateBlob(body []byte) ([]byte, int, bool) {
	_ = binary.BigEndian.Uint32(body[0:4]) // state_flags
	blobType := binary.BigEndian.Uint32(body[4:8])
	offset := binary.BigEndian.Uint32(body[8:12])
	if offset != 0 {
		return resResult(ptmBadInput), -1, true
	}
	var blob []byte
	var err error
	switch blobType {
	case blobPermanent:
		blob, err = s.dev.StateBlob()
	case blobVolatile:
		blob, err = s.dev.VolatileBlob()
	case blobSaveState:
		blob = nil // no separate save-state blob
	default:
		return resResult(ptmBadInput), -1, true
	}
	if err != nil {
		return resResult(ptmBadInput), -1, true
	}
	return resStateBlob(uint32(len(blob)), blob), -1, false
}

// readSetStateBlob reads the length-delimited body of CMD_SET_STATEBLOB (QEMU
// writes the 12-byte header and the body as separate socket writes) off conn
// and loads it. header is the 12-byte header the caller already read.
func (s *Server) readSetStateBlob(conn *net.UnixConn, header []byte) ([]byte, int, bool) {
	_ = binary.BigEndian.Uint32(header[0:4]) // state_flags
	blobType := binary.BigEndian.Uint32(header[4:8])
	length := binary.BigEndian.Uint32(header[8:12])
	if length > maxStateBlob {
		return resResult(ptmBadInput), -1, true
	}
	// The body arrives as a separate write (or several); ReadFull reassembles
	// it from the same connection as the header.
	var body []byte
	if length > 0 {
		body = make([]byte, length)
		if _, err := io.ReadFull(conn, body); err != nil {
			return resResult(ptmBadInput), -1, true
		}
	}

	var loadErr error
	switch blobType {
	case blobPermanent:
		loadErr = s.dev.LoadStateBlob(body)
	case blobVolatile:
		loadErr = s.dev.LoadVolatileBlob(body)
		if loadErr == nil {
			s.volatileLoaded.Store(true)
		}
	case blobSaveState:
		loadErr = nil // accepted and dropped
	default:
		return resResult(ptmBadInput), -1, true
	}
	if loadErr != nil {
		return resResult(ptmBadInput), -1, false
	}
	return resResult(ptmSuccess), -1, false
}

// startDataChannel adopts the fd QEMU passed via SCM_RIGHTS and serves TPM
// traffic on it, replacing any previous data channel.
func (s *Server) startDataChannel(fd int) {
	f := os.NewFile(uintptr(fd), "swtpm-data")
	if f == nil {
		_ = syscall.Close(fd)
		return
	}
	conn, err := net.FileConn(f) // dups the fd
	_ = f.Close()
	if err != nil {
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	if s.dataConn != nil {
		_ = s.dataConn.Close() // replace any prior data channel
	}
	s.dataConn = conn
	s.mu.Unlock()

	go s.serveData(conn)
}

// isDataConn reports whether conn is the live data channel.
func (s *Server) isDataConn(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dataConn == conn
}

// serveData reads framed TPM commands off the data channel, executes them, and
// writes back the raw responses, until the channel closes. While the channel
// is paused (CMD_STOP) it parks a command that arrives mid-pause and executes
// it only after the channel is unpaused by INIT.
func (s *Server) serveData(conn net.Conn) {
	defer func() {
		recover()
		s.mu.Lock()
		if s.dataConn == conn {
			s.dataConn = nil
		}
		s.mu.Unlock()
		_ = conn.Close()
	}()

	for {
		cmd, err := readTPMCommand(conn)
		if err != nil {
			return
		}
		if s.isPaused() {
			// A data-channel command arrived while the channel was paused
			// (QEMU never does this: its state transfer rides the control
			// channel). Hold the command and execute it only after the
			// channel is unpaused by INIT.
			s.waitPaused()
			if !s.isDataConn(conn) {
				return // replaced by a new data channel meanwhile
			}
		}
		s.dataInFlight.Add(1)
		resp := s.executeRecover(conn, cmd)
		s.dataInFlight.Done()
		if resp == nil {
			return // Execute panicked; the channel is closed by executeRecover
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// executeRecover runs one TPM command, converting a panic in Execute into a
// closed data channel instead of a process crash. It returns the response, or
// nil when the channel has been closed by a panic.
func (s *Server) executeRecover(conn net.Conn, cmd []byte) (resp []byte) {
	defer func() {
		if r := recover(); r != nil {
			_ = conn.Close()
			resp = nil
		}
	}()
	return s.dev.Execute(cmd)
}

// waitPaused blocks until the data channel is unpaused by INIT. The caller
// holds a command read off the paused channel and must not execute it until
// after INIT.
func (s *Server) waitPaused() {
	for {
		s.pauseMu.Lock()
		if !s.dataPaused {
			s.pauseMu.Unlock()
			return
		}
		un := s.unpause
		s.pauseMu.Unlock()
		<-un
	}
}

// readTPMCommand reads exactly one TPM 2.0 command: the 6-byte tag+size prefix
// determines the total length, and the remainder follows.
func readTPMCommand(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 6) // tag (2) + commandSize (4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(hdr[2:6])
	if size < tpmCmdHeaderLen || size > maxTPMFrame {
		return nil, fmt.Errorf("swtpm: bad TPM command size %d", size)
	}
	cmd := make([]byte, size)
	copy(cmd, hdr)
	if _, err := io.ReadFull(r, cmd[6:]); err != nil {
		return nil, err
	}
	return cmd, nil
}

// extractFD pulls the first file descriptor out of SCM_RIGHTS ancillary data.
func extractFD(oob []byte) (int, error) {
	if len(oob) == 0 {
		return -1, errors.New("swtpm: no fd in control message")
	}
	scms, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return -1, err
	}
	for _, scm := range scms {
		fds, err := syscall.ParseUnixRights(&scm)
		if err == nil && len(fds) > 0 {
			return fds[0], nil
		}
	}
	return -1, errors.New("swtpm: no fd in control message")
}

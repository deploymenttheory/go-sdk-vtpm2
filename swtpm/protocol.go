// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Deployment Theory.

// Package swtpm implements the swtpm control + data channel protocol that
// QEMU's tpm-emulator backend speaks, backed by an in-process TPM 2.0 command
// processor. It is wire-compatible with QEMU's backends/tpm/tpm_emulator.c
// (and swtpm's include/swtpm/tpm_ioctl.h): the control channel is a Unix
// stream socket carrying a 4-byte big-endian command code followed by that
// command's request struct; the data channel — whose fd QEMU passes via
// SCM_RIGHTS in CMD_SET_DATAFD — carries raw TPM 2.0 command and response
// blobs.
//
// The control channel is a byte stream, not a message channel: write
// boundaries are not preserved, one read may deliver part of a request or
// several requests at once, and the kernel reassembles the stream. A parser
// must read exactly one self-delimiting frame per command. The frames are
// fixed-size per command (see cmdBodySize), with one exception:
// CMD_SET_STATEBLOB is a fixed 12-byte header followed by a length-delimited
// state body that QEMU writes as a separate socket write; the parser reads
// the header, then reads the body off the same connection.
package swtpm

// Control command codes (CMD_*), sent as the first 4 bytes (big-endian) of
// each control request. Values match swtpm's tpm_ioctl.h.
const (
	cmdGetCapability       uint32 = 0x01
	cmdInit                uint32 = 0x02
	cmdShutdown            uint32 = 0x03
	cmdGetTPMEstablished   uint32 = 0x04
	cmdSetLocality         uint32 = 0x05
	cmdHashStart           uint32 = 0x06
	cmdHashData            uint32 = 0x07
	cmdHashEnd             uint32 = 0x08
	cmdCancelTPMCmd        uint32 = 0x09
	cmdStoreVolatile       uint32 = 0x0a
	cmdResetTPMEstablished uint32 = 0x0b
	cmdGetStateBlob        uint32 = 0x0c
	cmdSetStateBlob        uint32 = 0x0d
	cmdStop                uint32 = 0x0e
	cmdGetConfig           uint32 = 0x0f
	cmdSetDataFD           uint32 = 0x10
	cmdSetBufferSize       uint32 = 0x11
	cmdGetInfo             uint32 = 0x12
	cmdLockStorage         uint32 = 0x13
)

// setLocalityBodySize is the request-body length of CMD_SET_LOCALITY and
// CMD_RESET_TPMESTABLISHED: QEMU sends the whole ptm_loc struct — a
// uint8_t loc plus 3 pad bytes — so the body is 4 bytes, of which only the
// first is significant.
const setLocalityBodySize = 4

// stateBlobHeaderSize is the fixed header of CMD_GET_STATEBLOB and
// CMD_SET_STATEBLOB: state_flags u32, type u32, and offset u32 (GET) or
// length u32 (SET).
const stateBlobHeaderSize = 12

// cmdBodySize returns the exact fixed request-body length for a control
// command, or -1 when the command is unknown (its body cannot be consumed,
// so the connection must be closed). For CMD_SET_STATEBLOB this is only the
// 12-byte header; the length-delimited state body follows as a separate read
// in readSetStateBlob.
func cmdBodySize(cmd uint32) int {
	switch cmd {
	case cmdGetCapability, cmdShutdown, cmdGetTPMEstablished, cmdCancelTPMCmd,
		cmdStoreVolatile, cmdStop, cmdGetConfig, cmdSetDataFD:
		return 0
	case cmdInit, cmdSetBufferSize:
		return 4
	case cmdSetLocality, cmdResetTPMEstablished:
		return setLocalityBodySize
	case cmdGetInfo:
		return 16 // ptm_getinfo: flags u64 + offset u32 + 4 pad
	case cmdGetStateBlob, cmdSetStateBlob:
		return stateBlobHeaderSize
	default:
		return -1
	}
}

// Capability bits (PTM_CAP_*) reported by CMD_GET_CAPABILITY.
const (
	capInit                uint32 = 1
	capShutdown            uint32 = 1 << 1
	capGetTPMEstablished   uint32 = 1 << 2
	capSetLocality         uint32 = 1 << 3
	capHashing             uint32 = 1 << 4
	capCancelTPMCmd        uint32 = 1 << 5
	capStoreVolatile       uint32 = 1 << 6
	capResetTPMEstablished uint32 = 1 << 7
	capGetStateBlob        uint32 = 1 << 8
	capSetStateBlob        uint32 = 1 << 9
	capStop                uint32 = 1 << 10
	capGetConfig           uint32 = 1 << 11
	capSetDataFD           uint32 = 1 << 12
	capSetBufferSize       uint32 = 1 << 13
	capGetInfo             uint32 = 1 << 14
)

// advertisedCaps is the capability mask the server reports. It covers every
// control command the server implements and is a superset of QEMU's TPM 2.0
// requirement (INIT, SHUTDOWN, GET_TPMESTABLISHED, SET_LOCALITY,
// RESET_TPMESTABLISHED, SET_DATAFD, STOP, SET_BUFFERSIZE).
//
// GET_STATEBLOB and SET_STATEBLOB are advertised as well: QEMU refuses to
// start a live migration unless both are set, and the server implements the
// full state-blob lifecycle (single-response GET, header+body SET, the three
// blob types) so a migration can resume the guest with its TPM state intact.
const advertisedCaps = capInit | capShutdown | capGetTPMEstablished |
	capSetLocality | capCancelTPMCmd | capStoreVolatile | capResetTPMEstablished |
	capGetStateBlob | capSetStateBlob |
	capStop | capGetConfig | capSetDataFD | capSetBufferSize | capGetInfo

// State-blob types (PTM_BLOB_TYPE) in CMD_GET_STATEBLOB / CMD_SET_STATEBLOB.
// The emulator keeps the permanent and volatile parts of its state separate,
// so each type is served (or loaded) as its own blob.
const (
	blobPermanent uint32 = 1
	blobVolatile  uint32 = 2
	blobSaveState uint32 = 3
)

// ptm result codes. ptmSuccess (0) means the control command succeeded;
// ptmBadInput flags a malformed request.
const (
	ptmSuccess  uint32 = 0
	ptmBadInput uint32 = 0x00000003 // TPM_RC_BAD_PARAMETER-ish; nonzero = failure
)

// ptmInitFlagDeleteVolatile is PTM_INIT_FLAG_DELETE_VOLATILE in a CMD_INIT
// request's init_flags. The server ignores it: QEMU sets it on the
// post-migration INIT to drop the receiver's stale volatile state, but the
// server's volatile state is either what the migration just loaded (which is
// authoritative) or a fresh start, so there is nothing extra to delete.
const ptmInitFlagDeleteVolatile uint32 = 1

// tpmCmdHeaderLen is the fixed TPM 2.0 command/response header length (tag 2
// + size 4 + code 4); the size field at offset 2 delimits a data-channel
// frame.
const tpmCmdHeaderLen = 10

// tpmBufferSize is the command buffer the server advertises via
// CMD_SET_BUFFERSIZE. 4096 covers every command the processor handles.
const tpmBufferSize uint32 = 4096

// maxStateBlob caps a single CMD_SET_STATEBLOB body; a legitimate full TPM
// snapshot is far below this, so a bigger value is a corrupt or hostile
// request.
const maxStateBlob = 16 << 20

// maxTPMFrame caps a single data-channel TPM command/response, guarding
// against a bogus size field. The TPM 2.0 max command buffer is well under
// this.
const maxTPMFrame = 1 << 16

// infoJSON is the static description returned by CMD_GET_INFO. swtpm returns
// a JSON document; QEMU does not parse it in the normal path, but a
// well-formed answer keeps any probing client happy.
const infoJSON = `{"TPMSpecification":{"family":"2.0","level":0,"revision":164},` +
	`"TPMAttributes":{"manufacturer":"id:44505448","model":"vtpm2","version":"id:00000001"}}`

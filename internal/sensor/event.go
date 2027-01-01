package sensor

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// The layout of struct event in bpf/sensor.c.
const (
	startOffset    = 8
	pidOffset      = 16
	ppidOffset     = 20
	uidOffset      = 24
	nsPIDOffset    = 28
	kindOffset     = 32
	familyOffset   = 34
	portOffset     = 36
	addrOffset     = 40
	commOffset     = 56
	filenameOffset = commOffset + 16
	eventSize      = filenameOffset + 256
)

// The kinds and address families as the kernel writes them, on Linux.
const (
	kindExec    = 1
	kindConnect = 2
	kindFile    = 3

	familyUnix  = 1
	familyInet  = 2
	familyInet6 = 10
)

// kernelEvent is an event with what only the sensor needs.
type kernelEvent struct {
	model.RuntimeEvent
	start  uint64 // when the process started, in nanoseconds since boot
	nsPID  uint32 // the pid in Kestrel's PID namespace, 0 when not visible there
	socket bool   // a file event for a connection to a socket file
}

func decodeEvent(raw []byte, at time.Time) (kernelEvent, error) {
	if len(raw) < eventSize {
		return kernelEvent{}, fmt.Errorf("sensor: event of %d bytes, want %d", len(raw), eventSize)
	}
	le := binary.LittleEndian
	ev := kernelEvent{
		RuntimeEvent: model.RuntimeEvent{
			Timestamp: at,
			CgroupID:  le.Uint64(raw),
			PID:       le.Uint32(raw[pidOffset:]),
			PPID:      le.Uint32(raw[ppidOffset:]),
			UID:       le.Uint32(raw[uidOffset:]),
			Comm:      cString(raw[commOffset:filenameOffset]),
		},
		start: le.Uint64(raw[startOffset:]),
		nsPID: le.Uint32(raw[nsPIDOffset:]),
	}
	family := le.Uint16(raw[familyOffset:])
	switch kind := le.Uint16(raw[kindOffset:]); kind {
	case kindExec:
		ev.Kind = model.EventExec
		ev.Filename = cString(raw[filenameOffset:eventSize])
	case kindFile:
		ev.Kind = model.EventFile
		ev.Filename = cString(raw[filenameOffset:eventSize])
		ev.socket = family == familyUnix
	case kindConnect:
		ev.Kind = model.EventConnect
		var address netip.Addr
		switch family {
		case familyInet:
			address = netip.AddrFrom4([4]byte(raw[addrOffset:]))
		case familyInet6:
			// An IPv4 address reached through an IPv6 socket is the same place.
			address = netip.AddrFrom16([16]byte(raw[addrOffset:])).Unmap()
		default:
			return kernelEvent{}, fmt.Errorf("sensor: connection with address family %d", family)
		}
		ev.Address = address.String()
		ev.Port = binary.BigEndian.Uint16(raw[portOffset:])
	default:
		return kernelEvent{}, fmt.Errorf("sensor: event of kind %d", kind)
	}
	return ev, nil
}

// cString stops at the first NUL: the bytes after it are left over from
// earlier events.
func cString(b []byte) string {
	s, _, _ := bytes.Cut(b, []byte{0})
	return string(s)
}

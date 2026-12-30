package sensor

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// The layout of struct event in bpf/exec.c.
const (
	commOffset     = 24
	filenameOffset = commOffset + 16
	eventSize      = filenameOffset + 256
)

func decodeEvent(raw []byte, at time.Time) (model.RuntimeEvent, error) {
	if len(raw) < eventSize {
		return model.RuntimeEvent{}, fmt.Errorf("sensor: event of %d bytes, want %d", len(raw), eventSize)
	}
	le := binary.LittleEndian
	return model.RuntimeEvent{
		Timestamp: at,
		CgroupID:  le.Uint64(raw),
		PID:       le.Uint32(raw[8:]),
		PPID:      le.Uint32(raw[12:]),
		UID:       le.Uint32(raw[16:]),
		Comm:      cString(raw[commOffset:filenameOffset]),
		Filename:  cString(raw[filenameOffset:eventSize]),
	}, nil
}

// cString stops at the first NUL: the bytes after it are left over from
// earlier events.
func cString(b []byte) string {
	s, _, _ := bytes.Cut(b, []byte{0})
	return string(s)
}

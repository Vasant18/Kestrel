package sensor

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

func rawEvent(cgroup uint64, pid, ppid, uid uint32, comm, filename string) []byte {
	b := make([]byte, eventSize)
	le := binary.LittleEndian
	le.PutUint64(b, cgroup)
	le.PutUint32(b[8:], pid)
	le.PutUint32(b[12:], ppid)
	le.PutUint32(b[16:], uid)
	copy(b[commOffset:filenameOffset], comm)
	copy(b[filenameOffset:], filename)
	return b
}

func TestDecodeEvent(t *testing.T) {
	at := time.Unix(1700000000, 0)
	stale := rawEvent(1, 2, 3, 4, "sh\x00leftover", "/bin/sh\x00curl")
	long := strings.Repeat("a", 300)

	tests := []struct {
		name    string
		raw     []byte
		want    model.RuntimeEvent
		wantErr bool
	}{
		{
			name: "all fields",
			raw:  rawEvent(1<<40, 42, 1, 1000, "curl", "/usr/bin/curl"),
			want: model.RuntimeEvent{Timestamp: at, CgroupID: 1 << 40, PID: 42, PPID: 1, UID: 1000, Comm: "curl", Filename: "/usr/bin/curl"},
		},
		{
			name: "bytes after the NUL are dropped",
			raw:  stale,
			want: model.RuntimeEvent{Timestamp: at, CgroupID: 1, PID: 2, PPID: 3, UID: 4, Comm: "sh", Filename: "/bin/sh"},
		},
		{
			name: "fields without a NUL end at their size",
			raw:  rawEvent(1, 2, 3, 4, long, long),
			want: model.RuntimeEvent{Timestamp: at, CgroupID: 1, PID: 2, PPID: 3, UID: 4, Comm: long[:16], Filename: long[:256]},
		},
		{name: "short", raw: make([]byte, eventSize-1), wantErr: true},
		{name: "empty", raw: nil, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeEvent(tt.raw, at)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, want error %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

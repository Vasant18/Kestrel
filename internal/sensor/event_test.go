package sensor

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// rawEvent is what the kernel writes, built by the offsets of struct event.
func rawEvent(kind uint16, comm, filename string) []byte {
	b := make([]byte, eventSize)
	le := binary.LittleEndian
	le.PutUint64(b, 1<<40)
	le.PutUint64(b[startOffset:], 5_000_000_000)
	le.PutUint32(b[pidOffset:], 42)
	le.PutUint32(b[ppidOffset:], 7)
	le.PutUint32(b[uidOffset:], 1000)
	le.PutUint32(b[nsPIDOffset:], 12)
	le.PutUint16(b[kindOffset:], kind)
	copy(b[commOffset:filenameOffset], comm)
	copy(b[filenameOffset:], filename)
	return b
}

func rawConnect(family uint16, address string, port uint16) []byte {
	b := rawEvent(kindConnect, "curl", "left over")
	binary.LittleEndian.PutUint16(b[familyOffset:], family)
	binary.BigEndian.PutUint16(b[portOffset:], port)
	if address != "" {
		copy(b[addrOffset:], netip.MustParseAddr(address).AsSlice())
	}
	return b
}

func TestDecodeEvent(t *testing.T) {
	at := time.Unix(1700000000, 0)
	long := strings.Repeat("a", 300)
	want := func(kind, comm, filename, address string, port uint16, socket bool) kernelEvent {
		return kernelEvent{
			RuntimeEvent: model.RuntimeEvent{Timestamp: at, Kind: kind, CgroupID: 1 << 40, PID: 42, PPID: 7, UID: 1000,
				Comm: comm, Filename: filename, Address: address, Port: port},
			start: 5_000_000_000, nsPID: 12, socket: socket,
		}
	}
	unix := rawEvent(kindFile, "nc", "/var/run/docker.sock")
	binary.LittleEndian.PutUint16(unix[familyOffset:], familyUnix)

	tests := []struct {
		name    string
		raw     []byte
		want    kernelEvent
		wantErr bool
	}{
		{name: "program start", raw: rawEvent(kindExec, "curl", "/usr/bin/curl"),
			want: want("exec", "curl", "/usr/bin/curl", "", 0, false)},
		{name: "bytes after the NUL are dropped", raw: rawEvent(kindExec, "sh\x00leftover", "/bin/sh\x00curl"),
			want: want("exec", "sh", "/bin/sh", "", 0, false)},
		{name: "fields without a NUL end at their size", raw: rawEvent(kindFile, long, long),
			want: want("file", long[:16], long[:256], "", 0, false)},
		{name: "opened file", raw: rawEvent(kindFile, "cat", "shadow"),
			want: want("file", "cat", "shadow", "", 0, false)},
		{name: "socket file", raw: unix, want: want("file", "nc", "/var/run/docker.sock", "", 0, true)},
		{name: "IPv4", raw: rawConnect(familyInet, "192.0.2.7", 80),
			want: want("connect", "curl", "", "192.0.2.7", 80, false)},
		{name: "the port is in network byte order", raw: rawConnect(familyInet, "192.0.2.7", 0x1F90),
			want: want("connect", "curl", "", "192.0.2.7", 8080, false)},
		{name: "IPv6", raw: rawConnect(familyInet6, "fd00:ec2::254", 80),
			want: want("connect", "curl", "", "fd00:ec2::254", 80, false)},
		{name: "IPv4 mapped into IPv6", raw: rawConnect(familyInet6, "::ffff:169.254.169.254", 80),
			want: want("connect", "curl", "", "169.254.169.254", 80, false)},
		{name: "another family", raw: rawConnect(16, "", 0), wantErr: true},
		{name: "another kind", raw: rawEvent(9, "x", "y"), wantErr: true},
		{name: "no kind", raw: make([]byte, eventSize), wantErr: true},
		{name: "short", raw: rawEvent(kindExec, "x", "y")[:eventSize-1], wantErr: true},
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

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const machineIDFile = "/etc/machine-id"

// hostID returns an id for the machine a file names, or "" when there is none.
// The machine id itself is confidential (see machine-id(5)), so it is hashed.
func hostID(file string) string {
	data, err := os.ReadFile(file)
	text := strings.TrimSpace(string(data))
	if err != nil || text == "" || text == "uninitialized" {
		return ""
	}
	return hashID(text)
}

func hashID(s string) string {
	sum := sha256.Sum256([]byte("kestrel host " + s))
	return hex.EncodeToString(sum[:8])
}

func hostSource(kind, id, name string) model.Source {
	label := short(name, 128)
	if label == "" {
		label = id
	}
	return model.Source{Kind: kind, ID: id, Label: label}
}

// machineNodeID is the same for a Docker scan and a host scan of one machine.
func machineNodeID(host string) string {
	return model.ResourceID(model.NodeMachine, model.SourceHost, host)
}

func addMachine(b *model.Builder, host model.Source) {
	b.Add(model.Node{ID: machineNodeID(host.ID), Type: model.NodeMachine, Label: host.Label, Properties: map[string]any{
		model.PropProvider: model.SourceHost,
		model.PropRunning:  true,
	}})
}

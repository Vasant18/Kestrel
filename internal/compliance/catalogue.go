package compliance

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

//go:embed frameworks/*.yaml
var files embed.FS

const (
	listedComplete = "complete"
	listedPartial  = "partial"
)

// catalogue is one file of frameworks/.
type catalogue struct {
	Name   string `yaml:"name"`
	Title  string `yaml:"title"`
	Listed string `yaml:"listed"` // complete or partial
	Note   string `yaml:"note"`
	// Partial marks every control, for a framework whose controls all ask for
	// more than a configuration can show.
	Partial  bool    `yaml:"partial"`
	Controls []entry `yaml:"controls"`
}

type entry struct {
	ID      string `yaml:"id"`
	Text    string `yaml:"text"`
	Partial bool   `yaml:"partial"`
}

// catalogues reads every catalogue once, sorted by name.
var catalogues = sync.OnceValues(func() ([]catalogue, error) {
	list, err := files.ReadDir("frameworks")
	if err != nil {
		return nil, fmt.Errorf("compliance: %w", err)
	}
	var out []catalogue
	for _, f := range list {
		data, err := files.ReadFile("frameworks/" + f.Name())
		if err != nil {
			return nil, fmt.Errorf("compliance: %w", err)
		}
		c, err := parseCatalogue(data)
		if err == nil && c.Name+".yaml" != f.Name() {
			err = fmt.Errorf("the file is named for another framework than %q", c.Name)
		}
		if err != nil {
			return nil, fmt.Errorf("compliance: %s: %w", f.Name(), err)
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b catalogue) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
})

func parseCatalogue(data []byte) (catalogue, error) {
	var c catalogue
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	if err := dec.Decode(new(catalogue)); !errors.Is(err, io.EOF) {
		return c, errors.New("only one YAML document is allowed")
	}
	if c.Name == "" || c.Title == "" || len(c.Controls) == 0 {
		return c, errors.New("name, title and controls are needed")
	}
	if c.Listed != listedComplete && c.Listed != listedPartial {
		return c, fmt.Errorf("listed must be %s or %s", listedComplete, listedPartial)
	}
	seen := map[string]bool{}
	for _, e := range c.Controls {
		switch {
		case e.ID == "" || strings.TrimSpace(e.Text) == "":
			return c, errors.New("every control needs an id and a text")
		case seen[e.ID]:
			return c, fmt.Errorf("control %s is listed twice", e.ID)
		}
		seen[e.ID] = true
	}
	return c, nil
}

func names(all []catalogue) string {
	out := make([]string, len(all))
	for i, c := range all {
		out[i] = c.Name
	}
	return strings.Join(out, ", ")
}

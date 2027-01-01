package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// mayImport is the package table of docs/architecture.md.
var mayImport = map[string]string{
	"model": "", "sanitize": "", "classify": "", "fetch": "", "web": "",
	"dockerapi":  "sanitize",
	"workload":   "model classify",
	"datascan":   "model classify",
	"aws":        "model classify datascan workload fetch",
	"azure":      "model classify datascan workload fetch",
	"gcp":        "model classify datascan workload fetch",
	"kube":       "model classify datascan workload fetch",
	"collector":  "model classify workload dockerapi",
	"rules":      "model",
	"graph":      "model rules",
	"compliance": "model rules",
	"activity":   "model rules sanitize",
	"admission":  "model rules graph kube workload sanitize",
	"sensor":     "model sanitize rules dockerapi",
	"hub":        "model graph sanitize",
	"notify":     "model sanitize",
	"server":     "model graph compliance hub rules sanitize web",
}

// Third-party modules and the one package that may use each.
var modules = map[string]string{
	"go.yaml.in/yaml/v3":     "rules compliance kube admission",
	"github.com/cilium/ebpf": "sensor",
	"modernc.org/sqlite":     "graph",
}

func TestPackagesImportOnlyWhatTheyMay(t *testing.T) {
	const self = "github.com/Vasant18/Kestrel/"
	root := filepath.Join("..", "..")
	seen := 0
	for _, dir := range []string{"internal", "web"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			parts := strings.Split(filepath.ToSlash(rel), "/")
			pkg := parts[0]
			if pkg == "internal" {
				pkg = parts[1]
			}
			allowed, known := mayImport[pkg]
			if !known {
				t.Errorf("%s: package %s is not in the table", rel, pkg)
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			seen++
			for _, i := range f.Imports {
				name, _ := strconv.Unquote(i.Path.Value)
				if ours, ok := strings.CutPrefix(name, self); ok {
					other, _, _ := strings.Cut(strings.TrimPrefix(ours, "internal/"), "/")
					if other != pkg && !slices.Contains(strings.Fields(allowed), other) {
						t.Errorf("%s imports %s", rel, ours)
					}
					continue
				}
				if first, _, _ := strings.Cut(name, "/"); !strings.Contains(first, ".") {
					continue
				}
				ok := false
				for module, users := range modules {
					if name == module || strings.HasPrefix(name, module+"/") {
						ok = slices.Contains(strings.Fields(users), pkg)
					}
				}
				if !ok {
					t.Errorf("%s imports %s", rel, name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 20 {
		t.Errorf("only %d files were read", seen)
	}
}

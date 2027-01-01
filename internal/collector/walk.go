package collector

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"syscall"
)

const (
	// A walk looks into at most this many directories, and no deeper than this,
	// which also bounds how many are open at once.
	maxDirectories = 2_000_000
	maxWalkDepth   = 256
)

// unlisted is what a walk of a machine's directories could not look into.
type unlisted struct {
	names []string // the first few
	count int
	cut   bool // not every directory was reached
}

type walk struct {
	ctx     context.Context
	skip    []string
	deepest int
	seen    int
	out     unlisted
}

// unreadableDirectories lists every directory once, because Trivy says nothing
// about one it may not list: what is in it is just not there. Links are not
// followed, and the directories in skip are left out.
func unreadableDirectories(ctx context.Context, f rootFiles, skip []string) (unlisted, error) {
	w := &walk{ctx: ctx, skip: skip, deepest: maxWalkDepth}
	err := w.directory(f.root, ".", 0)
	return w.out, err
}

// directory lists one and goes on into what it holds. Each is opened from its
// parent: a path from the top would be resolved again for every directory.
func (w *walk) directory(root *os.Root, name string, depth int) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if w.seen == maxDirectories {
		w.out.cut = true
		return nil
	}
	w.seen++
	children, err := subdirectories(root)
	if err != nil {
		w.failed(name, err)
	}
	for _, child := range children {
		full := path.Join(name, child)
		if slices.Contains(w.skip, full) {
			continue
		}
		if depth == w.deepest {
			w.out.cut = true
			return nil
		}
		sub, err := openDirectory(root, child)
		if err != nil {
			w.failed(full, err)
			continue
		}
		err = w.directory(sub, full, depth+1)
		sub.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *walk) failed(name string, err error) {
	// One that went away or turned into something else while the machine runs
	// is not one that was refused.
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return
	}
	w.out.count++
	if len(w.out.names) < 5 {
		w.out.names = append(w.out.names, short(name, 200))
	}
}

// openDirectory opens a directory inside another. The "/." makes the name one
// that has to be a directory: a pipe put in its place is refused at once, where
// opening it by its name alone would wait for a writer.
func openDirectory(parent *os.Root, name string) (*os.Root, error) {
	return parent.OpenRoot(name + "/.")
}

// subdirectories returns the names of the directories in one, reading a large
// one in parts.
func subdirectories(root *os.Root) ([]string, error) {
	file, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var out []string
	for {
		entries, err := file.ReadDir(1024)
		for _, e := range entries {
			if e.IsDir() {
				out = append(out, e.Name())
			}
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

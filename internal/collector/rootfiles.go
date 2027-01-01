package collector

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
)

const (
	maxHostFile = 256 << 10
	maxEntries  = 1000 // of one directory
	maxLinks    = 16
)

// rootFiles reads the files of a tree that may be hostile: a mounted disk, an
// unpacked image or a repository. os.Root keeps every read inside it, only
// regular files are opened and every read is bounded. Names are relative, as in
// "etc/shadow".
type rootFiles struct{ root *os.Root }

// resolve follows links at the end of a name as the system whose root this is
// would: an absolute target starts at the root of the tree.
func (f rootFiles) resolve(name string) (string, fs.FileInfo, error) {
	for range maxLinks {
		info, err := f.root.Lstat(name)
		if err != nil || info.Mode()&fs.ModeSymlink == 0 {
			return name, info, err
		}
		target, err := f.root.Readlink(name)
		if err != nil {
			return name, nil, err
		}
		if path.IsAbs(target) {
			name = strings.TrimPrefix(path.Clean(target), "/")
		} else {
			name = path.Join(path.Dir(name), target)
		}
		if name == "" {
			name = "."
		}
	}
	return name, nil, errors.New("too many links")
}

func (f rootFiles) info(name string) (fs.FileInfo, error) {
	_, info, err := f.resolve(name)
	return info, err
}

// present reports whether a name exists. A link counts, whatever it leads to.
func (f rootFiles) present(name string) (bool, error) {
	_, err := f.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// open returns a regular file or a directory. Without O_NONBLOCK a named pipe
// would hold the scan for ever.
func (f rootFiles) open(name string) (*os.File, fs.FileInfo, error) {
	name, info, err := f.resolve(name)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return nil, nil, errors.New("not a regular file")
	}
	file, err := f.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	// It may have been replaced since.
	info, err = file.Stat()
	if err == nil && !info.Mode().IsRegular() && !info.IsDir() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

// read returns a whole regular file of at most max bytes.
func (f rootFiles) read(name string, max int) ([]byte, error) {
	file, info, err := f.open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info.IsDir() {
		return nil, errors.New("a directory")
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > max {
		return nil, errors.New("the file is too large")
	}
	return data, nil
}

// line returns the first line of a short file, or "" when it can not be read.
func (f rootFiles) line(name string) string {
	data, err := f.read(name, 4096)
	if err != nil {
		return ""
	}
	first, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimSpace(first)
}

// dir returns the names in a directory, sorted. More than maxEntries is an
// error: a list that was cut can not answer anything.
func (f rootFiles) dir(name string) ([]string, error) {
	file, info, err := f.open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if !info.IsDir() {
		return nil, errors.New("not a directory")
	}
	names, err := file.Readdirnames(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxEntries {
		return nil, errors.New("the directory has too many entries")
	}
	slices.Sort(names)
	return names, nil
}

// reason says why a file could not be read, without the path the error holds.
func reason(err error) string {
	var p *fs.PathError
	if errors.As(err, &p) {
		err = p.Err
	}
	return short(err.Error(), 100)
}

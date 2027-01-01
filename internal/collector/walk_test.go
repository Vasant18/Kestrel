package collector

import (
	"context"
	"io/fs"
	"os"
	"slices"
	"testing"
	"time"
)

func walked(t *testing.T, dir string, skip ...string) unlisted {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	out, err := unreadableDirectories(context.Background(), rootFiles{r}, skip)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A directory is unread when it may not be listed and when it may not be
// entered.
func TestWalkCountsWhatItCanNotList(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	dir := tree(t, map[string]file{
		"open/a/b/c": {}, "no-read/x": {}, "no-search/sub/x": {}, "a/closed/x": {}, "skipped/closed/x": {},
		// Links lead nowhere new.
		"link": {link: "no-read"}, "outside": {link: "/"},
	})
	for name, mode := range map[string]fs.FileMode{"no-read": 0o111, "no-search": 0o444, "a/closed": 0, "skipped/closed": 0} {
		full := dir + "/" + name
		if err := os.Chmod(full, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(full, 0o755) })
	}
	got := walked(t, dir, "skipped")
	slices.Sort(got.names)
	// What can be listed but not entered shows its names and no more.
	want := []string{"a/closed", "no-read", "no-search/sub"}
	if got.count != 3 || got.cut || !slices.Equal(got.names, want) && !slices.Equal(got.names, []string{"a/closed", "no-read", "no-search"}) {
		t.Errorf("%+v", got)
	}
}

func TestWalkStopsAtADepth(t *testing.T) {
	r, err := os.OpenRoot(tree(t, map[string]file{"a/b/c/x": {}}))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for deepest, cut := range map[int]bool{3: false, 2: true} {
		w := &walk{ctx: context.Background(), deepest: deepest}
		if err := w.directory(r, ".", 0); err != nil || w.out.cut != cut || w.out.count != 0 {
			t.Errorf("no deeper than %d: %+v %v", deepest, w.out, err)
		}
	}
}

// On a running machine a directory can be swapped for a pipe between being
// listed and being opened. Opening it must not wait for a writer.
func TestWalkDoesNotWaitOnAPipe(t *testing.T) {
	dir := tree(t, map[string]file{"pipe": {mode: fs.ModeNamedPipe}})
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	done := make(chan error, 1)
	go func() {
		sub, err := openDirectory(r, "pipe")
		if err == nil {
			sub.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a pipe was opened as a directory")
		}
	case <-time.After(5 * time.Second):
		t.Error("opening a pipe waited")
		// Let the goroutine end.
		if w, err := os.OpenFile(dir+"/pipe", os.O_WRONLY, 0); err == nil {
			w.Close()
		}
		<-done
	}
}

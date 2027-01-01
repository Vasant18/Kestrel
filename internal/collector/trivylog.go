package collector

import (
	"bytes"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const (
	maxLogLine  = 8 << 10
	maxLogNames = 1000
)

// trivyLog reads what Trivy logs about things it could not read. Trivy leaves
// such a thing out of the report and ends as if all was well, so without this
// a broken or unreadable file looks clean. Only file names are kept from a
// line: the rest can quote the file, or an address with a password in it.
type trivyLog struct {
	line       []byte
	long       bool // the line at hand is longer than is kept
	unread     map[string]bool
	denied     map[string]bool
	modules    map[string]bool
	unnamed    int // files that could not be read, whose names were not logged
	errors     int
	noPackages bool
}

func (l *trivyLog) Write(p []byte) (int, error) {
	for rest := p; len(rest) > 0; {
		end := bytes.IndexByte(rest, '\n')
		chunk := rest
		if end >= 0 {
			chunk = rest[:end]
		}
		if room := maxLogLine - len(l.line); len(chunk) > room {
			chunk, l.long = chunk[:room], true
		}
		l.line = append(l.line, chunk...)
		if end < 0 {
			break
		}
		l.read(string(l.line))
		l.line, l.long = l.line[:0], false
		rest = rest[end+1:]
	}
	return len(p), nil
}

var (
	logFile   = regexp.MustCompile(`\bfile_path=(?:"([^"]*)"|(\S+))`)
	logModule = regexp.MustCompile(`\bloc="([^":]*)`)
	// An analyzer's error names its file only in its text. What follows the
	// name can quote the file.
	logParsed = regexp.MustCompile("failed to parse ([^\\s:\"'`\\\\]{1,300}): ")
)

// The lines Trivy logs, at any level, when it goes on without what a file
// holds. Failures to collect licences or to tell direct from indirect
// dependencies lose no package and are not among them.
var unparsed = []string{
	"Analysis error", "Walk error", "Failed to parse uv lockfile", "Unable to parse METADATA file",
	"[dpkg] Parse error", "Unable to parse go.sum",
}

func (l *trivyLog) read(line string) {
	name := ""
	if m := logFile.FindStringSubmatch(line); m != nil {
		name = m[1] + m[2]
	}
	note := func(set *map[string]bool, name string) {
		if *set == nil {
			*set = map[string]bool{}
		}
		if len(*set) < maxLogNames {
			(*set)[short(name, 200)] = true
		}
	}
	lost := slices.ContainsFunc(unparsed, func(s string) bool { return strings.Contains(line, s) })
	switch {
	case strings.Contains(line, "Permission error"), lost && strings.Contains(line, "permission denied"):
		note(&l.denied, name)
	case lost:
		if m := logParsed.FindStringSubmatch(line); name == "" && m != nil {
			name = m[1]
		}
		if name == "" {
			l.unnamed++
			return
		}
		note(&l.unread, name)
	case strings.Contains(line, "No OS package is detected"):
		l.noPackages = true
	case !strings.Contains(line, "\tERROR\t"), strings.Contains(line, "collect licenses"):
	case strings.Contains(line, "Failed to load module"):
		if m := logModule.FindStringSubmatch(line); m != nil {
			name = m[1]
		}
		note(&l.modules, name)
	case name != "":
		note(&l.unread, name)
	default:
		l.errors++
	}
}

// lostFiles reports whether a file's content is missing from the report.
func (l *trivyLog) lostFiles() bool { return len(l.unread)+len(l.denied)+l.unnamed > 0 }

// warnings says what was not checked in the target, which is "the directory"
// or "it".
func (l *trivyLog) warnings(target string) []string {
	var out []string
	list := func(set map[string]bool) string {
		count := fmt.Sprint(len(set))
		if len(set) == maxLogNames {
			count = "at least " + count
		}
		return count + " (" + some(slices.Sorted(maps.Keys(set))) + ")"
	}
	if len(l.unread) > 0 {
		out = append(out, fmt.Sprintf("files of %s that Trivy could not read or parse, so what is in them was not checked: %s", target, list(l.unread)))
	}
	if l.unnamed > 0 {
		out = append(out, fmt.Sprintf("files of %s that Trivy could not read or parse and did not name: %d", target, l.unnamed))
	}
	if len(l.denied) > 0 {
		out = append(out, fmt.Sprintf("files of %s that Trivy was not allowed to read, so what is in them was not checked: %s", target, list(l.denied)))
	}
	if len(l.modules) > 0 {
		out = append(out, "Terraform modules could not be downloaded and were not checked; they are referred to in: "+list(l.modules))
	}
	if l.errors > 0 {
		out = append(out, fmt.Sprintf("Trivy logged %d errors while reading %s, so something in it may not have been checked", l.errors, target))
	}
	return out
}

// some lists the first few names.
func some(all []string) string {
	const max = 5
	if len(all) > max {
		return strings.Join(all[:max], ", ") + fmt.Sprintf(" and %d more", len(all)-max)
	}
	return strings.Join(all, ", ")
}

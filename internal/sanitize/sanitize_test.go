package sanitize

import "testing"

func TestText(t *testing.T) {
	tests := []struct {
		name, in string
		max      int
		want     string
	}{
		{"plain", "vuln-web", 20, "vuln-web"},
		{"terminal escape", "a\x1b[2Jb", 20, "a?[2Jb"},
		{"new lines", "a\nb\r\tc", 20, "a?b??c"},
		{"c1 control", "a\u009bb", 20, "a?b"},
		{"bidi override", "a‮b", 20, "a?b"},
		{"zero width", "a​b", 20, "a?b"},
		{"line separator", "a b", 20, "a?b"},
		{"invalid utf8", "a\xffb", 20, "a?b"},
		{"cut", "abcdef", 3, "abc..."},
		{"exact fit", "abc", 3, "abc"},
		{"no room", "abc", 0, ""},
		{"non latin kept", "café 日本", 20, "café 日本"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Text(tt.in, tt.max); got != tt.want {
				t.Errorf("Text(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
			}
		})
	}
}

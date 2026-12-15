package base

import (
	"encoding/binary"
	"testing"
)

// The string ends at the first NUL, runs to the end of the buffer without
// one, and is empty when the buffer starts with one.
func TestBeforeNulStopsAtTheFirstNul(t *testing.T) {
	cases := []struct{ in, want string }{
		{"ab\x00c\x00", "ab"},
		{"abc", "abc"},
		{"\x00abc", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := string(BeforeNul([]byte(c.in))); got != c.want {
			t.Errorf("BeforeNul(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := CStringLossy([]byte("a\xffb\x00c")); got != "a�b" {
		t.Errorf("CStringLossy = %q", got)
	}
}

func TestWideTextPairsSurrogatesAndStopsAtNulOnlyWhenTerminated(t *testing.T) {
	// "a", U+1F600 as a surrogate pair, NUL, "b".
	var bytes []byte
	for _, unit := range []uint16{0x61, 0xd83d, 0xde00, 0, 0x62} {
		bytes = binary.LittleEndian.AppendUint16(bytes, unit)
	}
	if got := Utf16leNulTerminated(bytes); got != "a\U0001f600" {
		t.Errorf("Utf16leNulTerminated = %q", got)
	}
	if got := Utf16leLossy(bytes); got != "a\U0001f600\x00b" {
		t.Errorf("Utf16leLossy = %q", got)
	}
}

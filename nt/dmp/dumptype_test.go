package dmp

import "testing"

// Not a port: DmpMem.HeaderDumpType reads the documented DUMP_HEADER64
// offset.
func TestHeaderDumpTypeOffsetMatchesTheHeaderLayout(t *testing.T) {
	if offDumpType != 0xf98 {
		t.Fatalf("DUMP_HEADER64.DumpType at %#x, want 0xf98", offDumpType)
	}
	if uint32(DumpTypeTriage) != dumpTypeTriage {
		t.Fatalf("DumpTypeTriage %#x, triage.go's %#x", uint32(DumpTypeTriage), dumpTypeTriage)
	}
}

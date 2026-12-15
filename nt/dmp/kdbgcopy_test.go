package dmp

import (
	"bytes"
	"testing"

	"github.com/jc-lab/go-minidump-parser/base"
)

// Not a port: DmpInfo.TriageDebuggerData is the embedded KDDEBUGGER_DATA64
// blob, kept whole, and only when it lies within the file.
func TestTriageDebuggerDataIsTheEmbeddedBlob(t *testing.T) {
	dump := makeTriageDump(nil, nil)
	blob := bytes.Repeat([]byte{0x5a}, 0x3a0)
	at := header64Size + 0x1000
	copy(dump[at:], blob)
	base.WriteU32(dump, header64Size+triageDebuggerDataOffset, uint32(at))
	base.WriteU32(dump, header64Size+triageDebuggerDataSize, uint32(len(blob)))

	info, _, err := ParseTriage(dump)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(info.TriageDebuggerData, blob) {
		t.Fatalf("copy %d bytes", len(info.TriageDebuggerData))
	}
	// It is a copy, not a view of the file.
	dump[at] = 0
	if info.TriageDebuggerData[0] != 0x5a {
		t.Fatal("the copy aliases the file")
	}

	base.WriteU32(dump, header64Size+triageDebuggerDataSize, uint32(len(dump)))
	if info, _, err := ParseTriage(dump); err != nil || info.TriageDebuggerData != nil {
		t.Fatalf("a copy past the file: %v, %d bytes", err, len(info.TriageDebuggerData))
	}
}

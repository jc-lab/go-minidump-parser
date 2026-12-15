package triagereport

import (
	"strings"
	"testing"

	"github.com/jc-lab/go-minidump-parser/base"
)

// Ported from the tests of src/analysis/triage_report/whea.rs.

type noMemory struct{ t *testing.T }

func (m noMemory) ReadVirtual(base.VirtAddr, []byte) error {
	m.t.Fatal("malformed header must be rejected before a record read")
	return nil
}

func TestMalformedWheaDescriptorBoundsAreRejected(t *testing.T) {
	var header [wheaHeaderSize]byte
	base.WriteU32(header[:], 0, wheaRecordSignature)
	base.WriteU16(header[:], 4, wheaSupportedRevision)
	base.WriteU32(header[:], 6, wheaRecordSignatureEnd)
	base.WriteU16(header[:], 10, 1)
	base.WriteU32(header[:], 20, wheaHeaderSize)

	state := decodeWheaHeaderAndRead(noMemory{t}, 0x1000, &header)
	if state.Decoded != nil {
		t.Fatal("malformed record unexpectedly decoded")
	}
	if !strings.Contains(state.Reason, "smaller than") {
		t.Fatalf("reason = %q", state.Reason)
	}
}

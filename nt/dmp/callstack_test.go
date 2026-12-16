package dmp

import (
	"errors"
	"testing"

	"github.com/jc-lab/go-minidump-parser/base"
)

// A triage dump's call stack starts at TopOfStack, the stack pointer the
// capture began at, and runs SizeOfCallStack bytes up from it. The reads
// stand in for the Rust test's block list; the TriageCallStack and
// TriageDebuggerData checks are Go additions.
func TestCallStackIsMappedUpFromTopOfStack(t *testing.T) {
	const top = 0xffffca86_47cc_a678
	dump := makeTriageDump(nil, nil)
	callStack := header64Size + 0x1000
	base.WriteU32(dump, header64Size+triageCallStackOffset, uint32(callStack))
	base.WriteU32(dump, header64Size+triageSizeOfCallStack, 0x100)
	base.WriteU64(dump, header64Size+triageTopOfStack, top)
	base.WriteU64(dump, callStack, 0xfffff801_e905_065b)
	base.WriteU64(dump, callStack+0xf8, 0x1234)

	mem, err := OpenBytes(dump)
	if err != nil {
		t.Fatal(err)
	}
	if mem.Info().TriageDebuggerData != nil {
		t.Fatal("a triage dump without a debugger data copy has none")
	}
	if cs := mem.Info().TriageCallStack; cs == nil || *cs != (TriageCallStack{TopOfStack: top, Size: 0x100}) {
		t.Fatalf("TriageCallStack %+v", cs)
	}
	var buf [8]byte
	if err := mem.ReadVirtual(top, buf[:]); err != nil || base.ReadU64(buf[:], 0) != 0xfffff801_e905_065b {
		t.Fatalf("[TopOfStack] = %x, %v", buf, err)
	}
	if err := mem.ReadVirtual(top+0xf8, buf[:]); err != nil || base.ReadU64(buf[:], 0) != 0x1234 {
		t.Fatalf("[TopOfStack+0xf8] = %x, %v", buf, err)
	}
	if err := mem.ReadVirtual(top-8, buf[:]); !errors.Is(err, base.ErrAddressNotInDump) {
		t.Fatalf("below TopOfStack: %v", err)
	}
}

package arch

import (
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/base"
)

// The stack pointer's number is where the encoding lists it, so a context's
// sp and its numbered slot never disagree.
func TestTheEncodedStackPointerIsWhereTheEncodingListsIt(t *testing.T) {
	for _, a := range All {
		listed := -1
		for i, name := range a.EncodedRegisters() {
			if name == a.SpRegister() {
				listed = i
			}
		}
		sp, ok := a.EncodedSP()
		if ok != (listed >= 0) || (ok && int(sp) != listed) {
			t.Errorf("%v: EncodedSP = %d,%v, listed at %d", a, sp, ok, listed)
		}
	}
}

func TestKernelSpaceIsClassifiedPerArchitecture(t *testing.T) {
	cases := []struct {
		a            Arch
		kernel, user base.VirtAddr
	}{
		{Amd64, 0xfffff80000001000, 0x00007ff000001000},
		{Arm64, 0xffff800000001000, 0x00007ff000001000},
	}
	for _, c := range cases {
		if !c.a.IsKernelAddress(c.kernel) {
			t.Errorf("%v rejected its own kernel address %#x", c.a, c.kernel)
		}
		if c.a.IsKernelAddress(c.user) {
			t.Errorf("%v accepted a user address %#x as kernel space", c.a, c.user)
		}
	}
	// An AArch64 kernel address is below the AMD64 canonical bound, so the
	// bit-55 rule is doing real work rather than agreeing by accident.
	if Amd64.IsKernelAddress(0x0080000000001000) {
		t.Error("amd64 classified 0x0080000000001000 as kernel")
	}
	if !Arm64.IsKernelAddress(0x0080000000001000) {
		t.Error("arm64 did not classify 0x0080000000001000 as kernel")
	}
}

func TestRegisterMapReadsKnownOffsets(t *testing.T) {
	m := Amd64.RegisterMap()
	buf := make([]byte, amd64.ContextSize)
	const wantRip uint64 = 0xfffff80000123456
	base.WriteU64(buf, amd64.OffsetRip, wantRip)
	if got, err := m.ReadU64("rip", buf); err != nil || got != wantRip {
		t.Errorf("rip = %#x, %v", got, err)
	}
	const wantRsp uint64 = 0xdeadbeef_cafebabe
	base.WriteU64(buf, amd64.OffsetRsp, wantRsp)
	if got, err := m.ReadU64("rsp", buf); err != nil || got != wantRsp {
		t.Errorf("rsp = %#x, %v", got, err)
	}
	const wantCr3 uint64 = 0x1234_5000
	extended := make([]byte, amd64.RegisterBufferSize)
	base.WriteU64(extended, amd64.OffsetCr3, wantCr3)
	if got, err := m.ReadU64("cr3", extended); err != nil || got != wantCr3 {
		t.Errorf("cr3 = %#x, %v", got, err)
	}
}

func TestRegisterMapRoundTripsWrites(t *testing.T) {
	m := Amd64.RegisterMap()
	buf := make([]byte, amd64.RegisterBufferSize)
	if err := m.WriteU64("rax", buf, 0x1122334455667788); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.ReadU64("rax", buf); got != 0x1122334455667788 {
		t.Errorf("rax = %#x", got)
	}
	if err := m.WriteU64("eflags", buf, 0x1_0000_0246); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.ReadU64("rfl", buf); got != 0x246 {
		t.Errorf("rfl = %#x, want the 4-byte eflags truncated", got)
	}
}

// A record without CONTEXT_SEGMENTS does not report ds; rip is in no group
// and always reports.
func TestContextRegistersHonorContextFlags(t *testing.T) {
	record := make([]byte, amd64.ContextSize)
	base.WriteU32(record, amd64.OffsetContextFlags, amd64.CONTEXT_CONTROL|amd64.CONTEXT_INTEGER)
	base.WriteU64(record, amd64.OffsetRip, 0x1000)
	regs := Amd64.ContextRegisters(record)
	if regs["rip"] != 0x1000 {
		t.Errorf("rip = %#x", regs["rip"])
	}
	if _, ok := regs["ds"]; ok {
		t.Error("ds reported without CONTEXT_SEGMENTS")
	}
	if _, ok := regs["cr3"]; ok {
		t.Error("a synthetic slot past the CONTEXT was reported")
	}
}

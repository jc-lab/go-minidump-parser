package bugchecks

import (
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
)

// Ported from ntoseye's src/nt/bugchecks/tests.rs.

func info(code uint32, parameters [4]uint64) *BugcheckInfo {
	return &BugcheckInfo{Code: code, Parameters: parameters}
}

func trapFrame(t *testing.T, i *BugcheckInfo) *uint64 {
	t.Helper()
	if addr, ok := BugcheckTrapFrameAddress(arch.Amd64, i); ok {
		return &addr
	}
	return nil
}

func faultIP(i *BugcheckInfo) *uint64 {
	if ip, ok := BugcheckFaultIP(i); ok {
		return &ip
	}
	return nil
}

func assertSome(t *testing.T, got *uint64, want uint64, what string) {
	t.Helper()
	if got == nil || *got != want {
		t.Errorf("%s: got %v, want Some(%#x)", what, deref(got), want)
	}
}

func assertNone(t *testing.T, got *uint64, what string) {
	t.Helper()
	if got != nil {
		t.Errorf("%s: got Some(%#x), want None", what, *got)
	}
}

func deref(p *uint64) any {
	if p == nil {
		return "None"
	}
	return *p
}

func TestTrapFrameParameterMappingMatchesDescriptors(t *testing.T) {
	frame := uint64(0xffff_b000_1234_5000)
	// PANIC_STACK_SWITCH: arg1.
	assertSome(t, trapFrame(t, info(0x2b, [4]uint64{frame, 0, 0, 0})), frame, "0x2b")
	// SET_OF_INVALID_CONTEXT: arg3.
	assertSome(t, trapFrame(t, info(0x30, [4]uint64{1, 2, frame, 0})), frame, "0x30")
	// KERNEL_MODE_EXCEPTION_NOT_HANDLED: arg3.
	assertSome(t, trapFrame(t, info(0x8e, [4]uint64{0xc0000005, 0, frame, 0})), frame, "0x8e")
	// KERNEL_SECURITY_CHECK_FAILURE: arg2.
	assertSome(t, trapFrame(t, info(0x139, [4]uint64{3, frame, 0, 0})), frame, "0x139")
	// KERNEL_MODE_EXCEPTION_NOT_HANDLED_M: arg3.
	assertSome(t, trapFrame(t, info(0x1000008e, [4]uint64{0xc0000005, 0, frame, 0})), frame, "0x1000008e")
	// UNSUPPORTED_INSTRUCTION_MODE: arg2.
	assertSome(t, trapFrame(t, info(0x151, [4]uint64{0, frame, 0, 0})), frame, "0x151")
}

func TestTrapFrameRequiresKernelPointer(t *testing.T) {
	assertNone(t, trapFrame(t, info(0x139, [4]uint64{3, 0, 0, 0})), "0x139")
	assertNone(t, trapFrame(t, info(0x8e, [4]uint64{0xc0000005, 0, 0x7ffe_0000, 0})), "0x8e")
}

func TestCodesWithoutDocumentedTrapFramesYieldNone(t *testing.T) {
	kernelPtr := uint64(0xffff_b000_1234_5000)
	for _, code := range []uint32{0x0a, 0x1e, 0x3b, 0x50, 0x7e, 0xd1} {
		p := kernelPtr
		got := trapFrame(t, info(code, [4]uint64{p, p, p, p}))
		if got != nil {
			t.Errorf("code %#x must not claim a trap frame", code)
		}
	}
}

func TestFaultIpParameterMappingMatchesDescriptors(t *testing.T) {
	parameters := [4]uint64{0x1111, 0x2222, 0x3333, 0x4444}
	assertSome(t, faultIP(info(0x151, parameters)), 0x1111, "0x151")
	for _, code := range []uint32{0x1e, 0x3b, 0x7e, 0x8e, 0x1000007e, 0x1000008e} {
		assertSome(t, faultIP(info(code, parameters)), 0x2222, "code")
	}
	for _, code := range []uint32{0x50, 0xcc, 0xcd, 0xce, 0xcf, 0xd5, 0xd6} {
		assertSome(t, faultIP(info(code, parameters)), 0x3333, "code")
	}
	for _, code := range []uint32{0x0a, 0x2e, 0xc5, 0xd0, 0xd1, 0xd3, 0xd4, 0x1ea} {
		assertSome(t, faultIP(info(code, parameters)), 0x4444, "code")
	}
	assertNone(t, faultIP(info(0xdead, parameters)), "0xdead")
}

func TestConditionalArgumentDescriptionsFollowParameterValues(t *testing.T) {
	cases := []struct {
		code       uint32
		parameters [4]uint64
		index      int
		want       string
	}{
		{0x77, [4]uint64{1, 0, 0, 0}, 1, "value where the kernel-stack signature should be"},
		{0x77, [4]uint64{0xc000000e, 0, 0, 0}, 1, "I/O status code"},
		{0x7a, [4]uint64{3, 0, 0, 0}, 2, "current process when parameter 1 is 1; zero when it is 2 or 3"},
		{0x7a, [4]uint64{3, 0, 1, 0}, 2, "address of the InPageSupport structure"},
		{0x7a, [4]uint64{5, 0, 0, 0}, 0, "address of the page-table entry (PTE)"},
		{0x9f, [4]uint64{4, 0, 0, 0}, 1, "timeout in seconds"},
		{0x12b, [4]uint64{0, 0, 1, 1}, 0, "compressed-store failure status"},
		{0x131, [4]uint64{3, 0, 0, 0}, 1, "saved thread"},
		{0x133, [4]uint64{1, 0, 0, 0}, 1, "watchdog period"},
		{0x143, [4]uint64{2, 0, 0, 0}, 1, "invalid-state subtype"},
		{0x159, [4]uint64{0x3001, 0, 0, 0}, 2, "PASID"},
		{0xc4, [4]uint64{0xf6, 0, 0, 0}, 3, "address inside the driver that referenced the handle"},
		{0xe6, [4]uint64{0x26, 0, 0, 0}, 2, "fault information (usually the physical address)"},
	}
	for _, c := range cases {
		got := BugcheckArgumentDescriptions(info(c.code, c.parameters))[c.index]
		if got != c.want {
			t.Errorf("%#x %#x [%d]: got %q, want %q", c.code, c.parameters, c.index, got, c.want)
		}
	}
}

func TestMinidumpAliasesReuseBaseParameterSchemas(t *testing.T) {
	for _, pair := range [][2]uint32{
		{0x1000007e, 0x7e},
		{0x1000007f, 0x7f},
		{0x1000008e, 0x8e},
		{0x100000ea, 0xea},
	} {
		alias, ok1 := LookupBugcheckDescriptor(pair[0])
		base, ok2 := LookupBugcheckDescriptor(pair[1])
		if !ok1 || !ok2 {
			t.Fatalf("%#x or %#x missing", pair[0], pair[1])
		}
		if alias.Arguments != base.Arguments {
			t.Errorf("%#x arguments %q != %#x arguments %q", pair[0], alias.Arguments, pair[1], base.Arguments)
		}
	}
}

func TestOnlyAnUnexpectedTrapTakesItsFaultFromTheStack(t *testing.T) {
	// A minidump of a double fault records 0x1000007F.
	if !TrapOnStackIsTheFault(0x7f) || !TrapOnStackIsTheFault(0x1000_007f) {
		t.Error("0x7f / 0x1000007f must take the fault from the stack")
	}
	// 0xD1 raised from KiPageFault crosses a trap frame too, but names the
	// faulting instruction in its parameters; 0x8E and 0x139 name their
	// trap frame there.
	for _, code := range []uint32{0xd1, 0x8e, 0x1000_008e, 0x139, 0x7e} {
		if TrapOnStackIsTheFault(code) {
			t.Errorf("%#x", code)
		}
	}
}

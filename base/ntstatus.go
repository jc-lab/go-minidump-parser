package base

// Windows error names from the Windows SDK ntstatus.h and winerror.h. The
// name tables are generated (ntstatus_names.go, by tools/gen_ntstatus.py).

const (
	DBG_CONTINUE                   uint32 = 0x0001_0002
	STATUS_WX86_SINGLE_STEP        uint32 = 0x4000_001E
	STATUS_WX86_BREAKPOINT         uint32 = 0x4000_001F
	DBG_PRINTEXCEPTION_C           uint32 = 0x4001_0006
	DBG_PRINTEXCEPTION_WIDE_C      uint32 = 0x4001_000A
	STATUS_GUARD_PAGE_VIOLATION    uint32 = 0x8000_0001
	STATUS_BREAKPOINT              uint32 = 0x8000_0003
	STATUS_SINGLE_STEP             uint32 = 0x8000_0004
	DBG_EXCEPTION_NOT_HANDLED      uint32 = 0x8001_0001
	STATUS_UNSUCCESSFUL            uint32 = 0xC000_0001
	STATUS_ACCESS_VIOLATION        uint32 = 0xC000_0005
	STATUS_IN_PAGE_ERROR           uint32 = 0xC000_0006
	STATUS_ILLEGAL_INSTRUCTION     uint32 = 0xC000_001D
	STATUS_FLOAT_DIVIDE_BY_ZERO    uint32 = 0xC000_008E
	STATUS_FLOAT_INVALID_OPERATION uint32 = 0xC000_0090
	STATUS_INTEGER_DIVIDE_BY_ZERO  uint32 = 0xC000_0094
	STATUS_INTEGER_OVERFLOW        uint32 = 0xC000_0095
	STATUS_PRIVILEGED_INSTRUCTION  uint32 = 0xC000_0096
	STATUS_STOWED_EXCEPTION        uint32 = 0xC000_027B
	STATUS_STACK_BUFFER_OVERRUN    uint32 = 0xC000_0409
)

// The ExceptionInformation[0] of the STATUS_BREAKPOINT that Windows on ARM64
// raises for a hardware watchpoint hit (BREAKPOINT_HW_WATCH, with the
// address accessed in [1]) and a hardware breakpoint hit
// (BREAKPOINT_HW_BREAK), as ksarm64.h defines them. Windows on x64 raises
// STATUS_SINGLE_STEP for both.
const (
	BREAKPOINT_HW_WATCH uint64 = 6
	BREAKPOINT_HW_BREAK uint64 = 7
)

type codeName struct {
	value uint32
	name  string
}

// NativeTrapCode is code, raised with parameters, as the trap it is to the
// debugger: a WOW64 thread's x86 single step and breakpoint are the native
// ones, and a hardware breakpoint or watchpoint hit that Windows on ARM64
// reports as a breakpoint of its own type is the debug trap x64 reports it
// as.
func NativeTrapCode(code uint32, parameters []uint64) uint32 {
	switch code {
	case STATUS_WX86_SINGLE_STEP:
		return STATUS_SINGLE_STEP
	case STATUS_WX86_BREAKPOINT:
		return STATUS_BREAKPOINT
	case STATUS_BREAKPOINT:
		if len(parameters) > 0 && (parameters[0] == BREAKPOINT_HW_WATCH || parameters[0] == BREAKPOINT_HW_BREAK) {
			return STATUS_SINGLE_STEP
		}
	}
	return code
}

func lookupName(table []codeName, code uint32) (string, bool) {
	for _, entry := range table {
		if entry.value == code {
			return entry.name, true
		}
	}
	return "", false
}

// NtstatusName is the NTSTATUS name of code, when it is one this package
// knows.
func NtstatusName(code uint32) (string, bool) {
	return lookupName(ntstatusNames, code)
}

// ExceptionCodeName is an exception code's NTSTATUS name, or "unknown".
func ExceptionCodeName(code uint32) string {
	if name, ok := NtstatusName(code); ok {
		return name
	}
	return "unknown"
}

// Win32ErrorName is the winerror.h name of a Win32 error code.
func Win32ErrorName(code uint32) (string, bool) {
	return lookupName(win32Names, code)
}

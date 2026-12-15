// Package bugchecks is the bugcheck (BSOD) knowledge base: the code table
// with each code's name, description and parameter meanings, and the
// symbol-free helpers that read a bugcheck's parameters. Ported from
// ntoseye's src/nt/bugchecks.rs and src/nt/bugchecks/table.rs.
//
// Derived from Microsoft Learn Windows driver debugger docs.
// Source: https://learn.microsoft.com/windows-hardware/drivers/debugger/bug-check-code-reference2
// Audited against all 379 linked code pages on 2026-07-16.
package bugchecks

import (
	"fmt"
	"strings"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
)

// BugcheckDescriptor is what the table knows of one bugcheck code.
type BugcheckDescriptor struct {
	Name        string  `yaml:"name"`
	Description *string `yaml:"description"`
	// Arguments are the code-only fallback meanings. Use
	// BugcheckArgumentDescriptions for a concrete stop because some
	// parameter schemas depend on parameter 1.
	Arguments [4]string `yaml:"arguments"`
}

// GenericBugcheckArgs are the parameter meanings of a code the table does
// not know.
var GenericBugcheckArgs = [4]string{"", "", "", ""}

// BugcheckDataSlots is the number of u64 slots in nt!KiBugCheckData
// (BugCheckCode + 4 parameters).
const BugcheckDataSlots = 5

// UnknownBugcheckName is the name of a code the table does not know.
const UnknownBugcheckName = "UNKNOWN_BUGCHECK"

// BugcheckInfo is a bugcheck as a backend or a dump header reports it: the
// code, its four parameters and, when the source names it, the responsible
// driver. Ported from ntoseye's src/backend/dbg_backend.rs.
type BugcheckInfo struct {
	Code       uint32    `json:"code"`
	Parameters [4]uint64 `json:"parameters"`
	Driver     *string   `json:"driver"`
}

// BugcheckArg is one bugcheck parameter and what it means for the code.
type BugcheckArg struct {
	Value uint64 `json:"value"`
	// Description is what this parameter holds for the bugcheck code. Empty
	// if the code has no documented meaning for this parameter.
	Description string `json:"description"`
}

// BugcheckFault is the instruction a bugcheck faulted at.
type BugcheckFault struct {
	// IP is the faulting instruction pointer.
	IP uint64 `json:"ip"`
	// Symbol is the symbol at IP.
	Symbol string `json:"symbol"`
	// Driver is the driver that contains IP. nil if IP is not in a loaded
	// driver.
	Driver *string `json:"driver"`
}

// BugcheckTrapFrame is a trap frame that a bugcheck parameter points to,
// with the reason that decoding failed.
//
// Unlike ntoseye's record, it has no decoded frame (the `frame` field and
// property): ntoseye's src/nt/trapframe.rs (KtrapFrame) is not ported.
type BugcheckTrapFrame struct {
	// Address is the address that the frame was read from.
	Address uint64 `json:"address"`
	// RipSymbol is the symbol at the interrupted instruction, when the frame
	// decoded.
	RipSymbol *string `json:"rip_symbol"`
	// Error is the reason that decoding failed. nil exactly when the frame
	// decoded.
	Error *string `json:"error"`
}

// BugcheckAnalysis is a decoded bugcheck (BSOD): the code resolved to a
// name and per-parameter descriptions, the responsible driver (from the dump
// record, the KD stream or the fault site), and the faulting instruction if
// it was identified. One source of truth for bugcheck analysis.
type BugcheckAnalysis struct {
	// Code is the bugcheck code.
	Code uint32 `json:"code"`
	// Name is the symbolic name (IRQL_NOT_LESS_OR_EQUAL).
	Name string `json:"name"`
	// Description is what the bugcheck means. nil if the code has no
	// description.
	Description *string `json:"description"`
	// Driver is the responsible driver, from the dump record or from the
	// fault site.
	Driver *string `json:"driver"`
	// Args are the four bugcheck parameters, each with its meaning for this
	// code.
	Args []BugcheckArg `json:"args"`
	// Fault is the faulting instruction. nil if none was identified.
	Fault *BugcheckFault `json:"fault"`
	// TrapFrames are the trap frames that the parameters point to.
	TrapFrames []BugcheckTrapFrame `json:"trap_frames"`
	// Source is where the data came from when not nt!KiBugCheckData's own
	// slots: "dump header" for a dump's recorded bugcheck, or a note that
	// nt!KiBugCheckData held a pointer to the real slots. nil when it was
	// read from those slots, or the target reported the bugcheck itself.
	Source *string `json:"source"`
}

// CodeHex is the code as zero-padded hex text (0x0000000a).
func (a *BugcheckAnalysis) CodeHex() string {
	// Rust's {:#010x} counts the 0x in the width; Go's %#010x does not.
	return fmt.Sprintf("0x%08x", a.Code)
}

// BugcheckName is the symbolic name of code, UnknownBugcheckName if the
// table does not know it (the fallback ntoseye's analyze_bugcheck uses).
func BugcheckName(code uint32) string {
	if d, ok := LookupBugcheckDescriptor(code); ok {
		return d.Name
	}
	return UnknownBugcheckName
}

// DescribeBugcheck is the symbol-free part of ntoseye's analyze_bugcheck:
// the code's name, description and per-parameter meanings, and the driver
// info names. Fault and TrapFrames stay empty and Source nil: finding the
// fault needs symbols and the loaded-module list (see BugcheckFaultIP and
// BugcheckTrapFrameAddress for where the parameters point).
func DescribeBugcheck(info *BugcheckInfo) BugcheckAnalysis {
	analysis := BugcheckAnalysis{
		Code:       info.Code,
		Name:       UnknownBugcheckName,
		Driver:     info.Driver,
		TrapFrames: []BugcheckTrapFrame{},
	}
	if d, ok := LookupBugcheckDescriptor(info.Code); ok {
		analysis.Name = d.Name
		analysis.Description = d.Description
	}
	descriptions := BugcheckArgumentDescriptions(info)
	analysis.Args = make([]BugcheckArg, len(info.Parameters))
	for i, value := range info.Parameters {
		analysis.Args[i] = BugcheckArg{Value: value, Description: descriptions[i]}
	}
	return analysis
}

// PlausibleBugcheckCode reports whether code (a KiBugCheckData slot) can
// be a bugcheck code: nonzero and 32-bit.
func PlausibleBugcheckCode(code uint64) bool {
	return code != 0 && code <= 0xffff_ffff
}

// systemRangeStart is the start of Windows' system address space,
// MmSystemRangeStart, on every architecture here (ntoseye's
// Paging::system_range_start for AMD64 and ARM64).
const systemRangeStart = 0xffff_8000_0000_0000

// LooksLikeKernelPointer reports whether value could be a kernel pointer on
// a: an address in Windows' system address space.
func LooksLikeKernelPointer(a arch.Arch, value uint64) bool {
	_ = a // both architectures share the system range start
	return value >= systemRangeStart
}

// ReadBugcheckData reads nt!KiBugCheckData at addr, an array of
// ULONG_PTR.
func ReadBugcheckData(mem base.MemoryReader, a arch.Arch, addr base.VirtAddr) ([BugcheckDataSlots]uint64, error) {
	var data [BugcheckDataSlots]uint64
	stride := a.PointerSize()
	buf := make([]byte, stride)
	for index := range data {
		if err := mem.ReadVirtual(addr+base.VirtAddr(uint64(index)*stride), buf); err != nil {
			return data, err
		}
		data[index] = uint64(a.DecodePointer(buf))
	}
	return data, nil
}

// ModuleFilename is the file name at the end of a Windows or POSIX module
// path.
func ModuleFilename(name string) string {
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		return name[i+1:]
	}
	return name
}

// BugcheckFaultIP is the faulting instruction address a bugcheck's
// parameters carry, for the codes that document one. ok is false when the
// code has none or the parameter is zero.
func BugcheckFaultIP(info *BugcheckInfo) (ip uint64, ok bool) {
	switch info.Code {
	// The instruction address is parameter 1.
	case 0x0000_0151:
		ip = info.Parameters[0]
	// The instruction address is parameter 2.
	case 0x0000_001e, 0x0000_003b, 0x0000_007e, 0x0000_008e, 0x1000_007e, 0x1000_008e:
		ip = info.Parameters[1]
	// The instruction address is parameter 3, when known.
	case 0x0000_0050, 0x0000_00cc, 0x0000_00cd, 0x0000_00ce, 0x0000_00cf, 0x0000_00d5,
		0x0000_00d6:
		ip = info.Parameters[2]
	// The instruction address is parameter 4.
	case 0x0000_000a, 0x0000_002e, 0x0000_00c5, 0x0000_00d0, 0x0000_00d1, 0x0000_00d3,
		0x0000_00d4, 0x0000_01ea:
		ip = info.Parameters[3]
	// Other bugchecks may carry addresses, but not necessarily a faulting
	// instruction. For example, 0x4a arg1 is the system-call routine and
	// often resolves to an ntdll syscall stub, not the responsible driver.
	default:
		ip = 0
	}
	return ip, ip != 0
}

// BugcheckTrapFrameAddress is the trap-frame address a bugcheck's
// parameters carry, per the documented parameter meanings (mirrors the
// descriptor text in the table). Filtered to kernel pointers so a
// zeroed/garbage parameter is never chased.
func BugcheckTrapFrameAddress(a arch.Arch, info *BugcheckInfo) (uint64, bool) {
	var addr uint64
	switch info.Code {
	// PANIC_STACK_SWITCH: parameter 1 is the trap frame.
	case 0x0000_002b:
		addr = info.Parameters[0]
	// SET_OF_INVALID_CONTEXT: parameter 3 is the trap frame address.
	case 0x0000_0030:
		addr = info.Parameters[2]
	// KERNEL_MODE_EXCEPTION_NOT_HANDLED and its minidump alias:
	// parameter 3 is the trap frame.
	case 0x0000_008e, 0x1000_008e:
		addr = info.Parameters[2]
	// KERNEL_SECURITY_CHECK_FAILURE: parameter 2 is the trap frame address.
	case 0x0000_0139:
		addr = info.Parameters[1]
	// UNSUPPORTED_INSTRUCTION_MODE: parameter 2 is the trap frame.
	case 0x0000_0151:
		addr = info.Parameters[1]
	default:
		return 0, false
	}
	if !LooksLikeKernelPointer(a, addr) {
		return 0, false
	}
	return addr, true
}

// TrapOnStackIsTheFault reports whether the innermost trap on a bugcheck's
// stack is the fault: an UNEXPECTED_KERNEL_MODE_TRAP is that trap (a double
// fault, say), so the instruction it interrupted is the fault. A minidump
// records the code as its alias, 0x1000007F.
func TrapOnStackIsTheFault(code uint32) bool {
	return code == 0x0000_007f || code == 0x1000_007f
}

const violationType = "violation type: "

// verifierArguments are the parameters of the Driver Verifier stops whose
// violation type (parameter 1) is known, the first naming that type.
func verifierArguments(code uint32, subcode uint64) ([4]string, bool) {
	switch {
	case code == 0x0000_00c4 && subcode == 0xf6:
		return [4]string{
			"violation type: a kernel handle was referenced as a user-mode handle",
			"handle value",
			"current process",
			"address inside the driver that referenced the handle",
		}, true
	case code == 0x0000_00e6 && subcode == 0x26:
		return [4]string{
			"violation type: an IOMMU detected a DMA violation",
			"device object of the faulting device",
			"fault information (usually the physical address)",
			"fault type (hardware-specific)",
		}, true
	}
	return [4]string{}, false
}

// VerifierViolation is what Driver Verifier stop code with violation type
// subcode means, for the types that are known.
func VerifierViolation(code uint32, subcode uint64) (string, bool) {
	args, ok := verifierArguments(code, subcode)
	if !ok {
		return "", false
	}
	return strings.CutPrefix(args[0], violationType)
}

// BugcheckArgumentDescriptions resolves parameter meanings that vary by
// bugcheck parameter values.
//
// BugcheckDescriptor.Arguments stays a code-only, conservative fallback;
// this function provides the precise schema used for a concrete stop.
func BugcheckArgumentDescriptions(info *BugcheckInfo) [4]string {
	if args, ok := verifierArguments(info.Code, info.Parameters[0]); ok {
		return args
	}
	p := info.Parameters
	switch {
	case info.Code == 0x0000_0077 && p[0] <= 2:
		return [4]string{
			"page retrieval result: 0 = page cache; 1 = disk; 2 = disk success with a short transfer",
			"value where the kernel-stack signature should be",
			"zero",
			"address of the kernel-stack signature",
		}
	case info.Code == 0x0000_0077:
		return [4]string{
			"status code",
			"I/O status code",
			"page-file number",
			"offset into the page file",
		}
	case info.Code == 0x0000_007a && p[0] >= 1 && p[0] <= 3 && p[2] == 0:
		return [4]string{
			"lock type held (1, 2, or 3)",
			"error status, usually an I/O status code",
			"current process when parameter 1 is 1; zero when it is 2 or 3",
			"virtual address that could not be paged into memory",
		}
	case info.Code == 0x0000_007a && p[0] >= 3 && p[0] <= 4 && p[2] != 0:
		return [4]string{
			"lock type held (3 or 4)",
			"error status, typically an I/O status code",
			"address of the InPageSupport structure",
			"faulting memory address",
		}
	case info.Code == 0x0000_007a:
		return [4]string{
			"address of the page-table entry (PTE)",
			"error status, usually an I/O status code",
			"PTE contents",
			"faulting memory address",
		}
	case info.Code == 0x0000_009f:
		switch p[0] {
		case 0x1:
			return [4]string{
				"violation type: device freed with an outstanding power request",
				"device object",
				"reserved",
				"reserved",
			}
		case 0x2:
			return [4]string{
				"violation type: power IRP completed without PoStartNextPowerIrp",
				"target device object, if available",
				"device object",
				"driver object, if available",
			}
		case 0x3:
			return [4]string{
				"violation type: a device blocked a power IRP for too long",
				"physical device object (PDO) of the stack",
				"nt!_TRIAGE_9F_POWER",
				"blocked IRP",
			}
		case 0x4:
			return [4]string{
				"violation type: power transition timed out waiting for PnP synchronization",
				"timeout in seconds",
				"thread holding the Plug-and-Play lock",
				"nt!_TRIAGE_9F_PNP",
			}
		case 0x5:
			return [4]string{
				"violation type: directed power transition timed out",
				"physical device object (PDO) of the stack",
				"POP_FX_DEVICE object",
				"reserved (zero)",
			}
		case 0x6:
			return [4]string{
				"violation type: directed power transition callback failed",
				"POP_FX_DEVICE object",
				"directed power down (1) or power up (0)",
				"reserved (zero)",
			}
		case 0x500:
			return [4]string{
				"violation type: power IRP completed without PoStartNextPowerIrp",
				"reserved",
				"target device object, if available",
				"device object",
			}
		}
		return [4]string{
			"power-state violation type",
			"meaning depends on parameter 1",
			"meaning depends on parameter 1",
			"meaning depends on parameter 1",
		}
	case info.Code == 0x0000_012b && p[2] == 0 && p[3] == 0:
		return [4]string{
			"virtual address mapped to the corrupted page",
			"physical page number",
			"zero",
			"zero",
		}
	case info.Code == 0x0000_012b:
		return [4]string{
			"compressed-store failure status",
			"compressed size of the page being read",
			"source buffer",
			"target buffer",
		}
	case info.Code == 0x0000_0131:
		switch p[0] {
		case 0:
			return [4]string{
				"failure type: invalid feature mask or extended processor state is disabled",
				"nonzero if extended state is enabled",
				"low 32 bits of the feature mask",
				"high 32 bits of the feature mask",
			}
		case 1:
			return [4]string{
				"failure type: save or restore attempted above DISPATCH_LEVEL",
				"IRQL",
				"reserved",
				"reserved",
			}
		case 2:
			return [4]string{
				"failure type: saved state is for an equal or higher level",
				"saved level",
				"current level",
				"reserved",
			}
		case 3:
			return [4]string{
				"failure type: saved state is for a different thread",
				"saved thread",
				"current thread",
				"reserved",
			}
		case 4:
			return [4]string{
				"failure type: saved state is for a different level",
				"saved level",
				"current level",
				"reserved",
			}
		}
		return [4]string{
			"extended-processor-state failure type",
			"meaning depends on parameter 1",
			"meaning depends on parameter 1",
			"meaning depends on parameter 1",
		}
	case info.Code == 0x0000_0133 && p[0] == 0:
		return [4]string{
			"violation type: a single DPC or ISR exceeded its time allotment",
			"DPC time count in ticks",
			"DPC time allotment in ticks",
			"nt!DPC_WATCHDOG_GLOBAL_TRIAGE_BLOCK",
		}
	case info.Code == 0x0000_0133 && p[0] == 1:
		return [4]string{
			"violation type: cumulative time at DISPATCH_LEVEL or above was excessive",
			"watchdog period",
			"nt!DPC_WATCHDOG_GLOBAL_TRIAGE_BLOCK",
			"reserved",
		}
	case info.Code == 0x0000_0143 && p[0] == 1:
		return [4]string{
			"failure type: PEP rejected a required notification",
			"PEP runtime notification type",
			"notification message",
			"processor device context issuing the notification",
		}
	case info.Code == 0x0000_0143 && p[0] == 2:
		return [4]string{
			"failure type: PEP returned an invalid processor idle state",
			"invalid-state subtype",
			"meaning depends on parameter 2",
			"meaning depends on parameter 2",
		}
	case info.Code == 0x0000_0159 && p[0]&0xf000 == 0x3000:
		return [4]string{
			"IOMMU vendor disambiguation (0x3xxx)",
			"status",
			"PASID",
			"directory base",
		}
	case info.Code == 0x0000_0159:
		return [4]string{
			"IOMMU vendor disambiguation",
			"fault packet",
			"vendor-specific fault-packet data",
			"vendor-specific fault-packet data",
		}
	}
	if d, ok := LookupBugcheckDescriptor(info.Code); ok {
		return d.Arguments
	}
	return GenericBugcheckArgs
}

package triagereport

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/target/mm"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// Triage of a Windows user-mode minidump: the exception the dump was
// written for, decoded; the stack walked from the exception's context; and
// the frame and module the failure is blamed on. None of the kernel
// findings (bugcheck, verifier, WHEA, power, blackboxes) apply: a user dump
// holds one process and no kernel. Ported from
// src/analysis/triage_report/user.rs.

// UserDumpTriage is what !analyze reports for a user-mode minidump beyond
// the fields it shares with a kernel report (the stack, the modules, the
// signature and the culprit): the process, the exception decoded, and the
// frame the failure is blamed on.
type UserDumpTriage struct {
	Process UserProcessSummary `json:"process"`
	// Exception is the exception the dump was written for; nil when it
	// records none.
	Exception *UserExceptionFinding `json:"exception"`
	// StackThread is the thread whose stack the report's backtrace is, and
	// the context the walk started from. nil if no thread is selected.
	StackThread *UserStackThread `json:"stack_thread"`
	// ExceptionRegisters are the general-purpose registers of the
	// exception's context, in display order. Empty without an exception,
	// or when its context is unusable.
	ExceptionRegisters []RegisterValue `json:"exception_registers"`
}

// RegisterValue is a register of the exception's context.
type RegisterValue struct {
	Name  string `json:"name"`
	Value uint64 `json:"value"`
}

// UserProcessSummary is the captured process, as the dump's streams record
// it.
type UserProcessSummary struct {
	// Name is the executable's file name, from the first module the dump
	// lists.
	Name *string `json:"name"`
	Pid  *uint32 `json:"pid"`
	// Arch is the architecture; its JSON form is AMD64 or ARM64, as
	// ntoseye's arch property.
	Arch         arch.Arch `json:"arch"`
	MajorVersion uint32    `json:"major_version"`
	MinorVersion uint32    `json:"minor_version"`
	BuildNumber  uint32    `json:"build_number"`
	// BuildString is MINIDUMP_MISC_INFO_4.BuildString.
	BuildString *string `json:"build_string"`
	// DumpTime is when the dump was written, in seconds since 1970 (UTC).
	DumpTime uint32 `json:"dump_time"`
	// CreateTime is when the process was created, in seconds since 1970
	// (UTC).
	CreateTime *uint32 `json:"create_time"`
	// CPUTimes is the user-mode and kernel-mode time the process had run,
	// in seconds (see UserTimeSecs and KernelTimeSecs).
	CPUTimes *userdump.ProcessCPUTimes `json:"-"`
	Threads  int                       `json:"threads"`
	Modules  int                       `json:"modules"`
	// UnloadedModules is the number of unloaded modules the dump lists.
	UnloadedModules int `json:"unloaded_modules"`
	// Handles is nil when the dump has no handle stream.
	Handles *int `json:"handles"`
}

// ArchName is AMD64 or ARM64.
func (s *UserProcessSummary) ArchName() string { return s.Arch.Label() }

// DumpTimeUTC is when the dump was written (ISO 8601 UTC).
func (s *UserProcessSummary) DumpTimeUTC() (string, bool) {
	return base.UnixTimeToISO(uint64(s.DumpTime))
}

// CreateTimeUTC is when the process was created (ISO 8601 UTC).
func (s *UserProcessSummary) CreateTimeUTC() (string, bool) {
	if s.CreateTime == nil {
		return "", false
	}
	return base.UnixTimeToISO(uint64(*s.CreateTime))
}

// UserTimeSecs is the user-mode time the process had run, in seconds.
func (s *UserProcessSummary) UserTimeSecs() (uint32, bool) {
	if s.CPUTimes == nil {
		return 0, false
	}
	return s.CPUTimes.User, true
}

// KernelTimeSecs is the kernel-mode time the process had run, in seconds.
func (s *UserProcessSummary) KernelTimeSecs() (uint32, bool) {
	if s.CPUTimes == nil {
		return 0, false
	}
	return s.CPUTimes.Kernel, true
}

// UserStackSource is where a report's stack was walked from:
// exception_context (the exception's CONTEXT, as .ecxr selects it) or
// thread_context (the selected thread's, as k walks it).
type UserStackSource string

const (
	StackExceptionContext UserStackSource = "exception_context"
	StackThreadContext    UserStackSource = "thread_context"
)

// UserStackThread is the thread a user dump report's stack belongs to.
type UserStackThread struct {
	Tid uint32 `json:"tid"`
	// ID is the thread's id as ~ lists it (<pid>.<tid> in hex); Tid
	// identifies the thread.
	ID     string          `json:"-"`
	Name   *string         `json:"name"`
	Source UserStackSource `json:"source"`
}

// UserExceptionKind is what kind of code an exception code is: ntstatus,
// cpp_exception, clr_exception, well_known, application_defined (customer
// bit set, no name), or unknown.
type UserExceptionKind string

const (
	// ExceptionNtstatus is an NTSTATUS, raised by the system or with its
	// value.
	ExceptionNtstatus UserExceptionKind = "ntstatus"
	// ExceptionCpp is a C++ throw (_CxxThrowException).
	ExceptionCpp UserExceptionKind = "cpp_exception"
	// ExceptionClr is a .NET exception the CLR raised.
	ExceptionClr UserExceptionKind = "clr_exception"
	// ExceptionWellKnown is a code a compiler, runtime, or debugging
	// convention defines.
	ExceptionWellKnown UserExceptionKind = "well_known"
	// ExceptionApplicationDefined is a code with the customer bit set and
	// no name: one the application chose.
	ExceptionApplicationDefined UserExceptionKind = "application_defined"
	ExceptionUnknown            UserExceptionKind = "unknown"
)

// ExceptionParameter is one ExceptionInformation entry, with what it means
// for the code when that is known.
type ExceptionParameter struct {
	Value uint64 `json:"value"`
	// Label is what the entry is for the code (access, address, ThrowInfo,
	// ...). nil if the code defines no meaning.
	Label *string `json:"label"`
	// Meaning is the value decoded: an access type, a status name, a
	// module.
	Meaning *string `json:"meaning"`
}

// CodeOwnerKind is what holds a code address.
type CodeOwnerKind string

const (
	// CodeOwnerModule is a loaded module.
	CodeOwnerModule CodeOwnerKind = "module"
	// CodeOwnerDynamicCode is no module, with a dynamic function table the
	// process registered covering the address, as for JIT-compiled code.
	CodeOwnerDynamicCode CodeOwnerKind = "dynamic_code"
	// CodeOwnerUnowned is no module and no dynamic function table.
	CodeOwnerUnowned CodeOwnerKind = "unowned"
)

// CodeOwner is what holds a code address: Kind module (Name, and System
// when it is part of Windows or a language runtime, which raise and
// dispatch exceptions on a caller's behalf), dynamic_code (no module; a
// dynamic function table covers it, TableStart..TableEnd), or unowned
// (Region: the memory, as the dump's memory-info list records it). Its JSON
// form is ntoseye's tagged record.
type CodeOwner struct {
	Kind       CodeOwnerKind
	Name       string
	System     bool
	TableStart uint64
	TableEnd   uint64
	Region     *string
}

func (o CodeOwner) MarshalJSON() ([]byte, error) {
	switch o.Kind {
	case CodeOwnerModule:
		return json.Marshal(struct {
			Kind   CodeOwnerKind `json:"kind"`
			Name   string        `json:"name"`
			System bool          `json:"system"`
		}{o.Kind, o.Name, o.System})
	case CodeOwnerDynamicCode:
		return json.Marshal(struct {
			Kind       CodeOwnerKind `json:"kind"`
			TableStart uint64        `json:"table_start"`
			TableEnd   uint64        `json:"table_end"`
		}{o.Kind, o.TableStart, o.TableEnd})
	}
	return json.Marshal(struct {
		Kind   CodeOwnerKind `json:"kind"`
		Region *string       `json:"region"`
	}{CodeOwnerUnowned, o.Region})
}

// UserFrame is a frame of the report's stack, as the analysis uses it.
type UserFrame struct {
	// Index is the frame's index in the report's backtrace.
	Index int    `json:"index"`
	IP    uint64 `json:"ip"`
	// Symbol is the frame's PDB symbol: always nil here, for a later step
	// with PDBs to fill. The analysis reads it when set, else Label.
	Symbol *string `json:"symbol"`
	// Label, Module and RVA are the frame's PDB-free name (see
	// unwind.StackFrame). Go additions.
	Label  string             `json:"label"`
	Module *string            `json:"module"`
	RVA    *uint32            `json:"rva"`
	Source unwind.FrameSource `json:"source"`
	Owner  CodeOwner          `json:"owner"`
}

// text is what the analysis reads as the frame's symbol.
func (f *UserFrame) text() string {
	if f.Symbol != nil {
		return *f.Symbol
	}
	return f.Label
}

// UserExceptionFinding is the exception a user-mode minidump was written
// for, decoded.
type UserExceptionFinding struct {
	Code uint32            `json:"code"`
	Kind UserExceptionKind `json:"kind"`
	// Name is the code's name, or what kind of code it is when it has
	// none.
	Name  string `json:"name"`
	Flags uint32 `json:"flags"`
	// FlagNames are the EXCEPTION_* flags set, with any unknown bits in
	// hex.
	FlagNames []string `json:"flag_names"`
	// Record is the address of a chained exception record, 0 for none.
	Record  uint64 `json:"record"`
	Address uint64 `json:"address"`
	// Symbol is the PDB symbol at Address: always nil here (see Label).
	Symbol *string `json:"symbol"`
	// Label is Address's PDB-free label. Go addition.
	Label string `json:"label"`
	// AddressOwner is what holds the exception address: the faulting
	// module.
	AddressOwner CodeOwner            `json:"address_owner"`
	Parameters   []ExceptionParameter `json:"parameters"`
	// Summary is what the parameters say, in one line (write to 0x10).
	Summary  *string `json:"summary"`
	ThreadID uint32  `json:"thread_id"`
	// Thread is the thread's id as ~ lists it.
	Thread     string  `json:"thread"`
	ThreadName *string `json:"thread_name"`
	// FaultingFrame is the index in the report's backtrace of the frame at
	// the exception address; nil when no frame is there.
	FaultingFrame *int `json:"faulting_frame"`
	// BlamedFrame is the first frame, from the faulting one outward,
	// outside the system modules: the code the failure is blamed on. nil
	// when every frame is in a system module or there is no stack.
	BlamedFrame *UserFrame `json:"blamed_frame"`
	// ModuleCaller is, when the blamed frame is in no module, the first
	// frame further out that a module holds: the module code that called
	// into it.
	ModuleCaller *UserFrame `json:"module_caller"`
}

func (e *UserExceptionFinding) text() string {
	if e.Symbol != nil {
		return *e.Symbol
	}
	return e.Label
}

var exceptionFlags = [...]struct {
	bit  uint32
	name string
}{
	{0x01, "EXCEPTION_NONCONTINUABLE"},
	{0x02, "EXCEPTION_UNWINDING"},
	{0x04, "EXCEPTION_EXIT_UNWIND"},
	{0x08, "EXCEPTION_STACK_INVALID"},
	{0x10, "EXCEPTION_NESTED_CALL"},
	{0x20, "EXCEPTION_TARGET_UNWIND"},
	{0x40, "EXCEPTION_COLLIDED_UNWIND"},
	{0x80, "EXCEPTION_SOFTWARE_ORIGINATE"},
}

// Exception codes a compiler, runtime, or debugging convention defines.
const (
	CPP_EH_EXCEPTION            uint32 = 0xE06D_7363
	CLR_EXCEPTION               uint32 = 0xE043_4352
	CLR_EXCEPTION_V2            uint32 = 0xE043_4F4D
	MS_VC_EXCEPTION             uint32 = 0x406D_1388
	DELAY_LOAD_MODULE_NOT_FOUND uint32 = 0xC06D_007E
	DELAY_LOAD_PROC_NOT_FOUND   uint32 = 0xC06D_007F
	DELPHI_EXCEPTION            uint32 = 0x0EED_FADE
)

// customerBit is the customer bit of an NTSTATUS-shaped code: the code is
// not Microsoft's.
const customerBit uint32 = 0x2000_0000

// fastFailCodes are the __fastfail codes (FAST_FAIL_* in winnt.h), by
// value.
var fastFailCodes = map[uint64]string{
	0: "FAST_FAIL_LEGACY_GS_VIOLATION", 1: "FAST_FAIL_VTGUARD_CHECK_FAILURE",
	2: "FAST_FAIL_STACK_COOKIE_CHECK_FAILURE", 3: "FAST_FAIL_CORRUPT_LIST_ENTRY",
	4: "FAST_FAIL_INCORRECT_STACK", 5: "FAST_FAIL_INVALID_ARG", 6: "FAST_FAIL_GS_COOKIE_INIT",
	7: "FAST_FAIL_FATAL_APP_EXIT", 8: "FAST_FAIL_RANGE_CHECK_FAILURE",
	9: "FAST_FAIL_UNSAFE_REGISTRY_ACCESS", 10: "FAST_FAIL_GUARD_ICALL_CHECK_FAILURE",
	11: "FAST_FAIL_GUARD_WRITE_CHECK_FAILURE", 12: "FAST_FAIL_INVALID_FIBER_SWITCH",
	13: "FAST_FAIL_INVALID_SET_OF_CONTEXT", 14: "FAST_FAIL_INVALID_REFERENCE_COUNT",
	18: "FAST_FAIL_INVALID_JUMP_BUFFER", 19: "FAST_FAIL_MRDATA_MODIFIED",
	20: "FAST_FAIL_CERTIFICATION_FAILURE", 21: "FAST_FAIL_INVALID_EXCEPTION_CHAIN",
	22: "FAST_FAIL_CRYPTO_LIBRARY", 23: "FAST_FAIL_INVALID_CALL_IN_DLL_CALLOUT",
	24: "FAST_FAIL_INVALID_IMAGE_BASE", 25: "FAST_FAIL_DLOAD_PROTECTION_FAILURE",
	26: "FAST_FAIL_UNSAFE_EXTENSION_CALL", 27: "FAST_FAIL_DEPRECATED_SERVICE_INVOKED",
	28: "FAST_FAIL_INVALID_BUFFER_ACCESS", 29: "FAST_FAIL_INVALID_BALANCED_TREE",
	30: "FAST_FAIL_INVALID_NEXT_THREAD", 31: "FAST_FAIL_GUARD_ICALL_CHECK_SUPPRESSED",
	32: "FAST_FAIL_APCS_DISABLED", 33: "FAST_FAIL_INVALID_IDLE_STATE",
	34: "FAST_FAIL_MRDATA_PROTECTION_FAILURE", 35: "FAST_FAIL_UNEXPECTED_HEAP_EXCEPTION",
	36: "FAST_FAIL_INVALID_LOCK_STATE", 37: "FAST_FAIL_GUARD_JUMPTABLE",
	38: "FAST_FAIL_INVALID_LONGJUMP_TARGET", 39: "FAST_FAIL_INVALID_DISPATCH_CONTEXT",
	40: "FAST_FAIL_INVALID_THREAD", 41: "FAST_FAIL_INVALID_SYSCALL_NUMBER",
	42: "FAST_FAIL_INVALID_FILE_OPERATION", 43: "FAST_FAIL_LPAC_ACCESS_DENIED",
	44: "FAST_FAIL_GUARD_SS_FAILURE", 45: "FAST_FAIL_LOADER_CONTINUITY_FAILURE",
	46: "FAST_FAIL_GUARD_EXPORT_SUPPRESSION_FAILURE", 47: "FAST_FAIL_INVALID_CONTROL_STACK",
	48: "FAST_FAIL_SET_CONTEXT_DENIED", 49: "FAST_FAIL_INVALID_IAT",
	50: "FAST_FAIL_HEAP_METADATA_CORRUPTION", 51: "FAST_FAIL_PAYLOAD_RESTRICTION_VIOLATION",
	52: "FAST_FAIL_LOW_LABEL_ACCESS_DENIED", 53: "FAST_FAIL_ENCLAVE_CALL_FAILURE",
	54: "FAST_FAIL_UNHANDLED_LSS_EXCEPTON", 55: "FAST_FAIL_ADMINLESS_ACCESS_DENIED",
	56: "FAST_FAIL_UNEXPECTED_CALL", 57: "FAST_FAIL_CONTROL_INVALID_RETURN_ADDRESS",
	58: "FAST_FAIL_UNEXPECTED_HOST_BEHAVIOR", 59: "FAST_FAIL_FLAGS_CORRUPTION",
	60: "FAST_FAIL_VEH_CORRUPTION", 61: "FAST_FAIL_ETW_CORRUPTION", 62: "FAST_FAIL_RIO_ABORT",
	63: "FAST_FAIL_INVALID_PFN", 64: "FAST_FAIL_GUARD_ICALL_CHECK_FAILURE_XFG",
	65: "FAST_FAIL_CAST_GUARD", 66: "FAST_FAIL_HOST_VISIBILITY_CHANGE",
	67: "FAST_FAIL_KERNEL_CET_SHADOW_STACK_ASSIST", 68: "FAST_FAIL_PATCH_CALLBACK_FAILED",
	69: "FAST_FAIL_NTDLL_PATCH_FAILED", 70: "FAST_FAIL_INVALID_FLS_DATA",
}

// UserExceptionName is the kind of an exception code and its name, or what
// it is when it has no name.
func UserExceptionName(code uint32) (UserExceptionKind, string) {
	switch code {
	case CPP_EH_EXCEPTION:
		return ExceptionCpp, "C++ exception"
	case CLR_EXCEPTION, CLR_EXCEPTION_V2:
		return ExceptionClr, "CLR exception"
	case MS_VC_EXCEPTION:
		return ExceptionWellKnown, "MS_VC_EXCEPTION (a thread name for the debugger)"
	case DELAY_LOAD_MODULE_NOT_FOUND:
		return ExceptionWellKnown, "delay-load failure: module not found"
	case DELAY_LOAD_PROC_NOT_FOUND:
		return ExceptionWellKnown, "delay-load failure: procedure not found"
	case DELPHI_EXCEPTION:
		return ExceptionWellKnown, "Delphi exception"
	}
	if name, ok := base.NtstatusName(code); ok {
		return ExceptionNtstatus, name
	}
	if code&customerBit != 0 {
		return ExceptionApplicationDefined, "application-defined code (customer bit set), no standard name"
	}
	return ExceptionUnknown, "unknown code"
}

// ExceptionFlagNames are the EXCEPTION_* names of flags, with bits no flag
// names in hex.
func ExceptionFlagNames(flags uint32) []string {
	names := []string{}
	var known uint32
	for _, flag := range exceptionFlags {
		known |= flag.bit
		if flags&flag.bit != 0 {
			names = append(names, flag.name)
		}
	}
	if flags&^known != 0 {
		names = append(names, fmt.Sprintf("%#x", flags&^known))
	}
	return names
}

func accessMeaning(value uint64) string {
	switch value {
	case 0:
		return "read"
	case 1:
		return "write"
	case 8:
		return "execute (DEP)"
	}
	return "unknown access"
}

func moduleMeaning(modules []guest.ModuleInfo, address uint64) *string {
	for i := range modules {
		if uint64(modules[i].BaseAddress) == address {
			return ptr(modules[i].Name)
		}
	}
	if module := moduleForAddress(modules, address); module != nil {
		return ptr("inside " + module.Name)
	}
	return nil
}

// DecodeExceptionParameters is the parameters of exception code, labelled
// and decoded where the code defines them, and what they say in one line.
func DecodeExceptionParameters(code uint32, values []uint64, modules []guest.ModuleInfo) ([]ExceptionParameter, *string) {
	at := func(index int) (uint64, bool) {
		if index < len(values) {
			return values[index], true
		}
		return 0, false
	}
	parameters := make([]ExceptionParameter, len(values))
	for i, value := range values {
		parameters[i] = ExceptionParameter{Value: value}
	}
	set := func(index int, label string, meaning *string) {
		if index < len(parameters) {
			parameters[index].Label = &label
			parameters[index].Meaning = meaning
		}
	}
	var summary *string
	switch code {
	case base.STATUS_ACCESS_VIOLATION, base.STATUS_GUARD_PAGE_VIOLATION, base.STATUS_IN_PAGE_ERROR:
		access, hasAccess := at(0)
		if hasAccess {
			set(0, "access", ptr(accessMeaning(access)))
		} else {
			set(0, "access", nil)
		}
		set(1, "address", nil)
		status := ""
		if value, ok := at(2); ok && code == base.STATUS_IN_PAGE_ERROR {
			name := "unknown status"
			if value <= 0xffff_ffff {
				if known, ok := base.NtstatusName(uint32(value)); ok {
					name = known
				}
			}
			set(2, "status", ptr(name))
			status = fmt.Sprintf(": %s (%#x)", name, value)
		}
		if address, ok := at(1); hasAccess && ok {
			switch access {
			case 0:
				summary = ptr(fmt.Sprintf("read from %#x%s", address, status))
			case 1:
				summary = ptr(fmt.Sprintf("write to %#x%s", address, status))
			case 8:
				summary = ptr(fmt.Sprintf("execute at %#x (DEP)%s", address, status))
			default:
				summary = ptr(fmt.Sprintf("unknown access %#x at %#x%s", access, address, status))
			}
		}
	case CPP_EH_EXCEPTION:
		if magic, ok := at(0); ok {
			name := "not a C++ EH magic number"
			switch magic {
			case 0x1993_0520:
				name = "EH_MAGIC_NUMBER1"
			case 0x1993_0521:
				name = "EH_MAGIC_NUMBER2"
			case 0x1993_0522:
				name = "EH_MAGIC_NUMBER3"
			case 0x0199_4000:
				name = "EH_PURE_MAGIC_NUMBER1"
			}
			set(0, "magic", &name)
		}
		set(1, "exception object", nil)
		set(2, "ThrowInfo", nil)
		if imageBase, ok := at(3); ok {
			set(3, "image base", moduleMeaning(modules, imageBase))
		}
		if object, ok := at(1); ok {
			summary = ptr(fmt.Sprintf("object at %#x", object))
		}
	case CLR_EXCEPTION, CLR_EXCEPTION_V2:
		set(0, "HRESULT", nil)
		// The CLR tags its exceptions with the runtime's own base in the
		// last of five parameters, so one runtime can tell its exceptions
		// from another's.
		if len(values) == 5 {
			set(4, "runtime base", moduleMeaning(modules, values[4]))
		}
		if hresult, ok := at(0); ok {
			summary = ptr(fmt.Sprintf("HRESULT 0x%08x", hresult))
		}
	case base.STATUS_STACK_BUFFER_OVERRUN:
		if value, ok := at(0); ok {
			name, known := fastFailCodes[value]
			if !known {
				name = "unknown fail-fast code"
			}
			set(0, "fail-fast code", ptr(name))
			summary = ptr("__fastfail: " + name)
		}
	case base.STATUS_STOWED_EXCEPTION:
		set(0, "stowed exceptions", nil)
		set(1, "count", nil)
		if count, ok := at(1); ok {
			summary = ptr(fmt.Sprintf("%d stowed exception(s)", count))
		}
	case MS_VC_EXCEPTION:
		set(0, "type", nil)
		set(1, "thread name", nil)
		set(2, "thread id", nil)
		set(3, "flags", nil)
	case DELAY_LOAD_MODULE_NOT_FOUND, DELAY_LOAD_PROC_NOT_FOUND:
		set(0, "DelayLoadInfo", nil)
	case base.DBG_PRINTEXCEPTION_C, base.DBG_PRINTEXCEPTION_WIDE_C:
		set(0, "length", nil)
		set(1, "string", nil)
	}
	return parameters, summary
}

// UndecorateTypeDescriptor is the C++ name a TypeDescriptor records,
// undecorated when it is a plain class, struct, or fundamental type;
// decorated otherwise (templates, pointers to classes), which a demangler
// can still read.
func UndecorateTypeDescriptor(name string) string {
	scoped := func(body string) (string, bool) {
		body, ok := strings.CutSuffix(body, "@@")
		if !ok || body == "" || strings.ContainsAny(body, "?$") {
			return "", false
		}
		parts := strings.Split(body, "@")
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		return strings.Join(parts, "::"), true
	}
	if body, ok := strings.CutPrefix(name, ".?AV"); ok {
		if decoded, ok := scoped(body); ok {
			return decoded
		}
		return name
	}
	if body, ok := strings.CutPrefix(name, ".?AU"); ok {
		if decoded, ok := scoped(body); ok {
			return decoded
		}
		return name
	}
	fundamental := map[string]string{
		".D": "char", ".E": "unsigned char", ".F": "short", ".G": "unsigned short",
		".H": "int", ".I": "unsigned int", ".J": "long", ".K": "unsigned long",
		".M": "float", ".N": "double", "._J": "__int64", "._K": "unsigned __int64",
		"._N": "bool", "._W": "wchar_t", ".PEAD": "char *", ".PEBD": "const char *",
		".PEA_W": "wchar_t *", ".PEB_W": "const wchar_t *",
	}
	if decoded, ok := fundamental[name]; ok {
		return decoded
	}
	return name
}

// CppThrownType is the type a 64-bit C++ throw threw: its ThrowInfo (RVAs
// from imageBase) names a CatchableTypeArray, whose first entry is the
// thrown type itself, and that names the TypeDescriptor holding the
// decorated name. read fills a buffer from process memory or fails.
func CppThrownType(throwInfo, imageBase uint64, read func(address uint64, buf []byte) bool) (string, bool) {
	const (
		throwInfoCatchableTypes = 12
		catchableTypeArrayFirst = 4
		catchableTypeType       = 4
		typeDescriptorName      = 16
		nameLimit               = 512
	)
	add := func(a, b uint64) (uint64, bool) { return a + b, a+b >= a }
	rva := func(address uint64, ok bool) (uint64, bool) {
		if !ok {
			return 0, false
		}
		var bytes [4]byte
		if !read(address, bytes[:]) {
			return 0, false
		}
		value := uint64(base.ReadU32(bytes[:], 0))
		if value == 0 {
			return 0, false
		}
		return add(imageBase, value)
	}
	if throwInfo == 0 || imageBase == 0 {
		return "", false
	}
	types, ok := rva(add(throwInfo, throwInfoCatchableTypes))
	if !ok {
		return "", false
	}
	catchable, ok := rva(add(types, catchableTypeArrayFirst))
	if !ok {
		return "", false
	}
	descriptor, ok := rva(add(catchable, catchableTypeType))
	if !ok {
		return "", false
	}
	nameAt, ok := add(descriptor, typeDescriptorName)
	if !ok {
		return "", false
	}
	var name []byte
	var b [1]byte
	for len(name) < nameLimit {
		address, ok := add(nameAt, uint64(len(name)))
		if !ok || !read(address, b[:]) {
			return "", false
		}
		if b[0] == 0 {
			break
		}
		name = append(name, b[0])
	}
	if !utf8.Valid(name) || !strings.HasPrefix(string(name), ".") {
		return "", false
	}
	return UndecorateTypeDescriptor(string(name)), true
}

func regionDescription(info *userdump.UserDumpInfo, address uint64) *string {
	region := info.Region(address)
	if region == nil {
		return nil
	}
	if mm.MemoryStateName(region.State) == "MEM_FREE" {
		return ptr("free memory")
	}
	var parts []string
	for _, part := range []string{
		mm.MemoryTypeName(region.Kind),
		mm.MemoryStateName(region.State),
		mm.PageProtectionName(region.Protect),
	} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return ptr(strings.Join(parts, " "))
}

// codeOwner is what holds code address address in the dump.
func codeOwner(info *userdump.UserDumpInfo, modules []guest.ModuleInfo, address uint64) CodeOwner {
	if module := moduleForAddress(modules, address); module != nil {
		return CodeOwner{Kind: CodeOwnerModule, Name: module.Name, System: IsUserSystemModule(module.Name)}
	}
	if _, _, ok := info.DynamicFunction(address); ok {
		for _, table := range info.FunctionTables {
			if address >= table.Minimum && address < table.Maximum {
				return CodeOwner{Kind: CodeOwnerDynamicCode, TableStart: table.Minimum, TableEnd: table.Maximum}
			}
		}
	}
	return CodeOwner{Kind: CodeOwnerUnowned, Region: regionDescription(info, address)}
}

// BlamedFrame is the frame the failure is blamed on: from start outward,
// the first frame owner does not place in a system module.
func BlamedFrame(trace *unwind.StackTrace, start int, owner func(uint64) CodeOwner) *UserFrame {
	return frameWhere(trace, start, owner, func(owner *CodeOwner) bool {
		return !(owner.Kind == CodeOwnerModule && owner.System)
	})
}

// ModuleCaller is the module code that called into a blamed frame in no
// module: from blamed.Index+1 outward, the first frame a module holds.
func ModuleCaller(trace *unwind.StackTrace, blamed *UserFrame, owner func(uint64) CodeOwner) *UserFrame {
	if blamed.Owner.Kind == CodeOwnerModule {
		return nil
	}
	return frameWhere(trace, blamed.Index+1, owner, func(owner *CodeOwner) bool {
		return owner.Kind == CodeOwnerModule
	})
}

func frameWhere(trace *unwind.StackTrace, start int, owner func(uint64) CodeOwner, wanted func(*CodeOwner) bool) *UserFrame {
	for index := max(start, 0); index < len(trace.Frames); index++ {
		frame := &trace.Frames[index]
		frameOwner := owner(frame.IP)
		if wanted(&frameOwner) {
			return &UserFrame{
				Index:  index,
				IP:     frame.IP,
				Label:  frame.Label,
				Module: frame.Module,
				RVA:    frame.RVA,
				Source: frame.Source,
				Owner:  frameOwner,
			}
		}
	}
	return nil
}

// generalRegisters are the general-purpose registers -v shows from the
// exception's context, in the register grid's order.
func generalRegisters(a arch.Arch, values map[string]uint64) []RegisterValue {
	names := amd64.GeneralRegisters[:]
	if a == arch.Arm64 {
		names = arm64.GeneralRegisters[:]
	}
	registers := []RegisterValue{}
	for _, name := range names {
		if value, ok := values[name]; ok {
			registers = append(registers, RegisterValue{Name: name, Value: value})
		}
	}
	return registers
}

func processSummary(info *userdump.UserDumpInfo) UserProcessSummary {
	summary := UserProcessSummary{
		Pid:             info.ProcessID,
		Arch:            info.Arch,
		MajorVersion:    info.System.MajorVersion,
		MinorVersion:    info.System.MinorVersion,
		BuildNumber:     info.System.BuildNumber,
		BuildString:     info.BuildString,
		DumpTime:        info.TimeDateStamp,
		CreateTime:      info.ProcessCreateTime,
		CPUTimes:        info.ProcessCPUTimes,
		Threads:         len(info.Threads),
		Modules:         len(info.Modules),
		UnloadedModules: len(info.UnloadedModules),
	}
	if name, ok := info.ProcessName(); ok {
		summary.Name = &name
	}
	if info.Handles != nil {
		summary.Handles = ptr(len(info.Handles))
	}
	return summary
}

// ExceptionRegisters are the registers of the context the dump's exception
// record holds, by name (ntoseye's Target::user_exception_registers).
func ExceptionRegisters(info *userdump.UserDumpInfo) (map[string]uint64, error) {
	if info.Exception == nil {
		return nil, base.DebugInfo("the minidump records no exception")
	}
	if info.Exception.ContextError != nil {
		return nil, base.DebugInfo("the exception's context is unusable: " + *info.Exception.ContextError)
	}
	if info.Exception.Context == nil {
		return nil, base.DebugInfo("the exception's context is unusable: the dump records none")
	}
	return info.Arch.ContextRegisters(info.Exception.Context), nil
}

// UserInput is what BuildUser reads: a user-mode minidump's records, and
// how to walk and label its stacks.
type UserInput struct {
	// Info is the parsed minidump (userdump.UserDump.Info()); required.
	Info *userdump.UserDumpInfo
	// Walker walks the report's stack: from the exception's context when
	// the dump records an exception, else from the selected thread's
	// context, at most TriageBacktraceLimit frames. Its Label names
	// addresses, and its Memory and Modules stand in for Memory and
	// Modules when those are nil. nil leaves the stack unwalked unless
	// Backtrace is given.
	Walker *unwind.Walker
	// Backtrace, when set, is the stack the collector already walked (from
	// the context described above); the Walker does not walk then.
	Backtrace *unwind.StackTrace
	// Thread selects the thread whose stack and context a dump without an
	// exception reports (and the RunStatus thread); nil means the
	// exception's thread, else the first thread the dump lists.
	Thread *uint32
	// Memory reads process memory: the C++ ThrowInfo a C++ exception names.
	// nil means Walker.Memory; with neither the thrown type is not read.
	Memory base.MemoryReader
	// Modules are the process's modules; nil means Walker.Modules, else
	// Info.ModuleInfos().
	Modules []guest.ModuleInfo
	// Label names an address without symbols; nil means Walker.Label, else
	// module+0xoff.
	Label func(address uint64) string
	// Warnings are failures the collector met, copied to the report.
	Warnings []string
}

// BuildUser is the triage report of a user-mode minidump (ntoseye's
// user::build); nil without Info.
func BuildUser(in UserInput) *TriageReport {
	info := in.Info
	if info == nil {
		return nil
	}
	walker := in.Walker
	modules := in.Modules
	if modules == nil && walker != nil && walker.Modules != nil {
		modules = walker.Modules
	}
	if modules == nil {
		modules = info.ModuleInfos()
	}
	memory := in.Memory
	if memory == nil && walker != nil {
		memory = walker.Memory
	}
	label := in.Label
	if label == nil && walker != nil {
		label = walker.Label
	}
	if label == nil {
		label = moduleLabeler(modules)
	}
	warnings := append([]string{}, in.Warnings...)
	unloaded := make([]dmp.UnloadedDriver, 0, len(info.UnloadedModules))
	for _, module := range info.UnloadedModules {
		end := module.Base + uint64(module.Size)
		if end < module.Base {
			end = ^uint64(0)
		}
		unloaded = append(unloaded, dmp.UnloadedDriver{Name: module.Name, StartAddress: module.Base, EndAddress: end})
	}

	selected := in.selectedThread()
	exceptionRegisters := []RegisterValue{}
	var backtrace *unwind.StackTrace
	var stackThread *UserStackThread
	if exception := info.Exception; exception != nil {
		stackThread = &UserStackThread{
			Tid:    exception.ThreadID,
			ID:     info.BackendThreadID(exception.ThreadID),
			Name:   threadName(info, exception.ThreadID),
			Source: StackExceptionContext,
		}
		backtrace = in.Backtrace
		registers, err := ExceptionRegisters(info)
		switch {
		case err == nil:
			exceptionRegisters = generalRegisters(info.Arch, registers)
			if backtrace == nil && walker != nil {
				trace := walker.StackTraceFromValues(registers, TriageBacktraceLimit).StackTrace()
				backtrace = &trace
			}
		case backtrace == nil:
			warnings = append(warnings, fmt.Sprintf("exception stack: %v", err))
		default:
			warnings = append(warnings, fmt.Sprintf("exception registers: %v", err))
		}
		if backtrace == nil && err == nil {
			warnings = append(warnings, "exception stack: neither a Walker nor a Backtrace was given")
		}
	} else {
		backtrace = in.Backtrace
		if selected != nil {
			stackThread = &UserStackThread{
				Tid:    selected.Tid,
				ID:     info.BackendThreadID(selected.Tid),
				Name:   selected.Name,
				Source: StackThreadContext,
			}
		}
		if backtrace == nil {
			switch {
			case selected == nil:
				warnings = append(warnings, "backtrace: the minidump lists no thread to walk")
			case selected.ContextError != nil:
				warnings = append(warnings, "backtrace: the thread's context is unusable: "+*selected.ContextError)
			case selected.Context == nil:
				warnings = append(warnings, "backtrace: the thread's context is unusable: the dump records none")
			case walker == nil:
				warnings = append(warnings, "backtrace: neither a Walker nor a Backtrace was given")
			default:
				trace := walker.StackTraceFromContext(selected.Context, TriageBacktraceLimit).StackTrace()
				backtrace = &trace
			}
		}
	}

	status := RunStatus{}
	if selected != nil {
		status.CurrentThread = info.BackendThreadID(selected.Tid)
		if selected.Context != nil && selected.ContextError == nil {
			if pc, ok := info.Arch.ContextRegisters(selected.Context)[info.Arch.PcRegister()]; ok {
				text := label(pc)
				status.Rip, status.Label = &pc, &text
			}
		}
	}

	var exception *UserExceptionFinding
	var dumpException *dmp.DmpException
	if info.Exception != nil {
		exception = exceptionFinding(info, info.Exception, modules, memory, label, backtrace)
		dumpException = &dmp.DmpException{
			Code:       info.Exception.Code,
			Flags:      info.Exception.Flags,
			Address:    info.Exception.Address,
			Parameters: append([]uint64{}, info.Exception.Parameters...),
		}
	}
	report := &TriageReport{
		Status:          status,
		Exception:       dumpException,
		Backtrace:       backtrace,
		Modules:         nonNil(modules),
		UnloadedDrivers: unloaded,
		Blackboxes:      []BlackboxFinding{},
		User: &UserDumpTriage{
			Process:            processSummary(info),
			Exception:          exception,
			StackThread:        stackThread,
			ExceptionRegisters: exceptionRegisters,
		},
		Warnings: warnings,
	}
	report.FailureSignature = UserFailureSignature(report)
	report.Culprit = UserCulpritAttribution(report)
	return report
}

func (in *UserInput) selectedThread() *userdump.UserThreadInfo {
	info := in.Info
	switch {
	case in.Thread != nil:
		return info.Thread(*in.Thread)
	case info.Exception != nil:
		if thread := info.Thread(info.Exception.ThreadID); thread != nil {
			return thread
		}
	}
	if len(info.Threads) > 0 {
		return &info.Threads[0]
	}
	return nil
}

func threadName(info *userdump.UserDumpInfo, tid uint32) *string {
	if thread := info.Thread(tid); thread != nil {
		return thread.Name
	}
	return nil
}

func exceptionFinding(info *userdump.UserDumpInfo, exception *userdump.UserException, modules []guest.ModuleInfo,
	memory base.MemoryReader, label func(uint64) string, backtrace *unwind.StackTrace) *UserExceptionFinding {
	kind, name := UserExceptionName(exception.Code)
	parameters, summary := DecodeExceptionParameters(exception.Code, exception.Parameters, modules)
	if exception.Code == CPP_EH_EXCEPTION && len(exception.Parameters) == 4 && memory != nil {
		object, throwInfo, imageBase := exception.Parameters[1], exception.Parameters[2], exception.Parameters[3]
		read := func(address uint64, buf []byte) bool {
			return memory.ReadVirtual(base.VirtAddr(address), buf) == nil
		}
		if thrown, ok := CppThrownType(throwInfo, imageBase, read); ok {
			summary = ptr(fmt.Sprintf("%s object at %#x", thrown, object))
		}
	}
	owner := func(address uint64) CodeOwner { return codeOwner(info, modules, address) }
	finding := &UserExceptionFinding{
		Code:         exception.Code,
		Kind:         kind,
		Name:         name,
		Flags:        exception.Flags,
		FlagNames:    ExceptionFlagNames(exception.Flags),
		Record:       exception.Record,
		Address:      exception.Address,
		Label:        label(exception.Address),
		AddressOwner: owner(exception.Address),
		Parameters:   parameters,
		Summary:      summary,
		ThreadID:     exception.ThreadID,
		Thread:       info.BackendThreadID(exception.ThreadID),
		ThreadName:   threadName(info, exception.ThreadID),
	}
	if backtrace != nil {
		start := 0
		for index := range backtrace.Frames {
			if backtrace.Frames[index].IP == exception.Address {
				finding.FaultingFrame = ptr(index)
				start = index
				break
			}
		}
		// A stack that never reaches the exception address is blamed from
		// its top: it is still the faulting thread's.
		finding.BlamedFrame = BlamedFrame(backtrace, start, owner)
		if finding.BlamedFrame != nil {
			finding.ModuleCaller = ModuleCaller(backtrace, finding.BlamedFrame, owner)
		}
	}
	return finding
}

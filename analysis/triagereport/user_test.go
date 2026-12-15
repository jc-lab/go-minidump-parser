package triagereport

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
)

// Ported from the tests of src/analysis/triage_report/user.rs.

func userModules() []guest.ModuleInfo {
	return []guest.ModuleInfo{
		module("app.exe", 0x1_4000_0000, 0x10_0000),
		module("KERNELBASE.dll", 0x7ff9_0000_0000, 0x40_0000),
		module("VCRUNTIME140.dll", 0x7ff8_0000_0000, 0x2_0000),
		module("clr.dll", 0x7ff7_0000_0000, 0x100_0000),
	}
}

func userFrame(ip uint64, label string, source unwind.FrameSource) unwind.StackFrame {
	return unwind.StackFrame{IP: ip, Label: label, Source: source}
}

func ownerIn(modules []guest.ModuleInfo, jit uint64) func(uint64) CodeOwner {
	return func(address uint64) CodeOwner {
		if module := moduleForAddress(modules, address); module != nil {
			return CodeOwner{Kind: CodeOwnerModule, Name: module.Name, System: IsUserSystemModule(module.Name)}
		}
		if address == jit {
			return CodeOwner{Kind: CodeOwnerDynamicCode, TableStart: jit &^ 0xfff, TableEnd: jit&^0xfff + 0x1000}
		}
		return CodeOwner{Kind: CodeOwnerUnowned}
	}
}

func text(value *string) string {
	if value == nil {
		return "<nil>"
	}
	return *value
}

func TestAccessViolationParametersNameTheAccessAndTarget(t *testing.T) {
	parameters, summary := DecodeExceptionParameters(base.STATUS_ACCESS_VIOLATION, []uint64{1, 0x10}, nil)
	if text(parameters[0].Label) != "access" || text(parameters[0].Meaning) != "write" {
		t.Fatalf("parameter 0 = %s, %s", text(parameters[0].Label), text(parameters[0].Meaning))
	}
	if text(parameters[1].Label) != "address" {
		t.Fatalf("parameter 1 = %s", text(parameters[1].Label))
	}
	if text(summary) != "write to 0x10" {
		t.Fatalf("summary = %s", text(summary))
	}

	if _, summary := DecodeExceptionParameters(base.STATUS_ACCESS_VIOLATION, []uint64{8, 0xdead_0000}, nil); text(summary) != "execute at 0xdead0000 (DEP)" {
		t.Fatalf("summary = %s", text(summary))
	}
	if _, summary := DecodeExceptionParameters(base.STATUS_ACCESS_VIOLATION, []uint64{0, 0}, nil); text(summary) != "read from 0x0" {
		t.Fatalf("summary = %s", text(summary))
	}
	parameters, summary = DecodeExceptionParameters(base.STATUS_ACCESS_VIOLATION, []uint64{3, 0x20}, nil)
	if text(parameters[0].Meaning) != "unknown access" || text(summary) != "unknown access 0x3 at 0x20" {
		t.Fatalf("meaning = %s, summary = %s", text(parameters[0].Meaning), text(summary))
	}
	// A truncated record decodes what it has.
	parameters, summary = DecodeExceptionParameters(base.STATUS_ACCESS_VIOLATION, []uint64{1}, nil)
	if len(parameters) != 1 || summary != nil {
		t.Fatalf("parameters = %d, summary = %s", len(parameters), text(summary))
	}
}

func TestInPageErrorNamesTheUnderlyingStatus(t *testing.T) {
	parameters, summary := DecodeExceptionParameters(base.STATUS_IN_PAGE_ERROR, []uint64{0, 0x7ff0_1000, 0xC000_009C}, nil)
	if text(parameters[2].Label) != "status" || text(parameters[2].Meaning) != "STATUS_DEVICE_DATA_ERROR" {
		t.Fatalf("parameter 2 = %s, %s", text(parameters[2].Label), text(parameters[2].Meaning))
	}
	if text(summary) != "read from 0x7ff01000: STATUS_DEVICE_DATA_ERROR (0xc000009c)" {
		t.Fatalf("summary = %s", text(summary))
	}
}

func TestCppExceptionParametersAreLabelledAndNameTheThrowingImage(t *testing.T) {
	parameters, summary := DecodeExceptionParameters(CPP_EH_EXCEPTION,
		[]uint64{0x1993_0520, 0x5000, 0x1_4000_2000, 0x1_4000_0000}, userModules())
	var labels []string
	for _, parameter := range parameters {
		labels = append(labels, text(parameter.Label))
	}
	if want := []string{"magic", "exception object", "ThrowInfo", "image base"}; !slices.Equal(labels, want) {
		t.Fatalf("labels = %v, want %v", labels, want)
	}
	if text(parameters[0].Meaning) != "EH_MAGIC_NUMBER1" || text(parameters[3].Meaning) != "app.exe" {
		t.Fatalf("meanings = %s, %s", text(parameters[0].Meaning), text(parameters[3].Meaning))
	}
	if text(summary) != "object at 0x5000" {
		t.Fatalf("summary = %s", text(summary))
	}
}

func TestClrRuntimeTagIsLabelledOnlyInTheFiveParameterForm(t *testing.T) {
	modules := userModules()
	parameters, summary := DecodeExceptionParameters(CLR_EXCEPTION, []uint64{0x8013_1500, 0, 0, 0, 0x7ff7_0000_0000}, modules)
	if text(parameters[4].Label) != "runtime base" || text(parameters[4].Meaning) != "clr.dll" {
		t.Fatalf("parameter 4 = %s, %s", text(parameters[4].Label), text(parameters[4].Meaning))
	}
	if text(summary) != "HRESULT 0x80131500" {
		t.Fatalf("summary = %s", text(summary))
	}
	parameters, _ = DecodeExceptionParameters(CLR_EXCEPTION, []uint64{1, 2, 3}, modules)
	if parameters[2].Label != nil {
		t.Fatalf("parameter 2 = %s", text(parameters[2].Label))
	}
}

func TestFailFastCodeIsNamed(t *testing.T) {
	parameters, summary := DecodeExceptionParameters(base.STATUS_STACK_BUFFER_OVERRUN, []uint64{2}, nil)
	if text(parameters[0].Meaning) != "FAST_FAIL_STACK_COOKIE_CHECK_FAILURE" {
		t.Fatalf("meaning = %s", text(parameters[0].Meaning))
	}
	if text(summary) != "__fastfail: FAST_FAIL_STACK_COOKIE_CHECK_FAILURE" {
		t.Fatalf("summary = %s", text(summary))
	}
	parameters, _ = DecodeExceptionParameters(base.STATUS_STACK_BUFFER_OVERRUN, []uint64{16}, nil)
	if text(parameters[0].Meaning) != "unknown fail-fast code" {
		t.Fatalf("meaning = %s", text(parameters[0].Meaning))
	}
}

func TestExceptionCodesAreNamedByKind(t *testing.T) {
	if kind, name := UserExceptionName(0xE06D_7363); kind != ExceptionCpp || name != "C++ exception" {
		t.Fatalf("0xe06d7363 = %s, %s", kind, name)
	}
	if kind, _ := UserExceptionName(0xE043_4F4D); kind != ExceptionClr {
		t.Fatalf("0xe0434f4d = %s", kind)
	}
	if kind, name := UserExceptionName(0xC000_0005); kind != ExceptionNtstatus || name != "STATUS_ACCESS_VIOLATION" {
		t.Fatalf("0xc0000005 = %s, %s", kind, name)
	}
	// The customer bit marks a code the application chose; it has no
	// standard name.
	if kind, _ := UserExceptionName(0xE0D7_E5E1); kind != ExceptionApplicationDefined {
		t.Fatalf("0xe0d7e5e1 = %s", kind)
	}
	if kind, _ := UserExceptionName(0xC0AB_CDEF); kind != ExceptionUnknown {
		t.Fatalf("0xc0abcdef = %s", kind)
	}
}

func TestExceptionFlagsAreNamedAndUnknownBitsKept(t *testing.T) {
	if names := ExceptionFlagNames(0x81); !slices.Equal(names, []string{"EXCEPTION_NONCONTINUABLE", "EXCEPTION_SOFTWARE_ORIGINATE"}) {
		t.Fatalf("0x81 = %v", names)
	}
	if names := ExceptionFlagNames(0x300); !slices.Equal(names, []string{"0x300"}) {
		t.Fatalf("0x300 = %v", names)
	}
	if names := ExceptionFlagNames(0); len(names) != 0 {
		t.Fatalf("0 = %v", names)
	}
}

func TestTypeDescriptorNamesUndecoratePlainTypesOnly(t *testing.T) {
	for name, want := range map[string]string{
		".?AVruntime_error@std@@": "std::runtime_error",
		".?AUFault@@":             "Fault",
		".H":                      "int",
		".PEBD":                   "const char *",
		// A template keeps its decoration rather than a wrong guess.
		".?AV?$basic_string@DU?$char_traits@D@std@@@std@@": ".?AV?$basic_string@DU?$char_traits@D@std@@@std@@",
	} {
		if got := UndecorateTypeDescriptor(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestThrownTypeFollowsTheThrowInfoRvas(t *testing.T) {
	const imageBase uint64 = 0x1_4000_0000
	memory := map[uint64]byte{}
	put := func(address uint64, bytes []byte) {
		for offset, b := range bytes {
			memory[address+uint64(offset)] = b
		}
	}
	u32 := func(value uint32) []byte { return binary.LittleEndian.AppendUint32(nil, value) }
	// ThrowInfo at +0x1000: pCatchableTypeArray (offset 12) -> +0x2000.
	put(imageBase+0x1000+12, u32(0x2000))
	// CatchableTypeArray: count, then the first CatchableType -> +0x3000.
	put(imageBase+0x2000, u32(2))
	put(imageBase+0x2004, u32(0x3000))
	// CatchableType: properties, then pType -> +0x4000.
	put(imageBase+0x3004, u32(0x4000))
	// TypeDescriptor: vftable, spare, then the name.
	put(imageBase+0x4010, []byte(".?AVlogic_error@std@@\x00"))
	read := func(address uint64, buf []byte) bool {
		for offset := range buf {
			value, ok := memory[address+uint64(offset)]
			if !ok {
				return false
			}
			buf[offset] = value
		}
		return true
	}
	if thrown, ok := CppThrownType(imageBase+0x1000, imageBase, read); !ok || thrown != "std::logic_error" {
		t.Fatalf("thrown = %q, %v", thrown, ok)
	}
	// A ThrowInfo whose pages the dump lacks yields nothing.
	if thrown, ok := CppThrownType(imageBase+0x9000, imageBase, read); ok {
		t.Fatalf("thrown = %q", thrown)
	}
}

func TestARaiseInASystemModuleIsBlamedOnItsCaller(t *testing.T) {
	modules := userModules()
	stack := trace(
		userFrame(0x7ff9_0000_1000, "kernelbase!RaiseException+0x8a", unwind.SourceCurrent),
		userFrame(0x7ff8_0000_2000, "vcruntime140!_CxxThrowException+0x90", unwind.SourceUnwind),
		userFrame(0x1_4000_3000, "app!Parse+0x40", unwind.SourceUnwind),
	)
	blamed := BlamedFrame(stack, 0, ownerIn(modules, 0))
	if blamed == nil || blamed.Index != 2 {
		t.Fatalf("blamed = %+v", blamed)
	}
	if want := (CodeOwner{Kind: CodeOwnerModule, Name: "app.exe"}); blamed.Owner != want {
		t.Fatalf("owner = %+v, want %+v", blamed.Owner, want)
	}
}

func TestACallerInNoModuleIsReportedAsSuch(t *testing.T) {
	modules := userModules()
	stack := trace(
		userFrame(0x7ff9_0000_1000, "kernelbase!RaiseException+0x8a", unwind.SourceCurrent),
		userFrame(0x7ff6_0000_0040, "0x7ff600000040", unwind.SourceUnwind),
		userFrame(0x7ff6_0000_0040, "0x7ff600000040", unwind.SourceUnwind),
		userFrame(0x7ff9_0000_2000, "kernelbase!Callback+0x10", unwind.SourceUnwind),
		userFrame(0x1_4000_3000, "app!Main+0x40", unwind.SourceUnwind),
	)
	owner := ownerIn(modules, 0x7ff6_0000_0040)
	blamed := BlamedFrame(stack, 0, owner)
	if blamed == nil || blamed.Index != 1 || blamed.Owner.Kind != CodeOwnerDynamicCode {
		t.Fatalf("blamed = %+v", blamed)
	}
	// What called into the JIT code is the next frame a module holds,
	// system or not.
	if caller := ModuleCaller(stack, blamed, owner); caller == nil || caller.Index != 3 {
		t.Fatalf("caller = %+v", caller)
	}
	// A blamed frame in a module has no caller to name.
	app := BlamedFrame(stack, 4, owner)
	if caller := ModuleCaller(stack, app, owner); caller != nil {
		t.Fatalf("caller = %+v", caller)
	}
	// Only system frames: nothing to blame.
	stack = trace(userFrame(0x7ff7_0000_0100, "clr!IL_Throw+0x10", unwind.SourceCurrent))
	if blamed := BlamedFrame(stack, 0, ownerIn(modules, 0)); blamed != nil {
		t.Fatalf("blamed = %+v", blamed)
	}
}

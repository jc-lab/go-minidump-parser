package triagereport

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/bugchecks"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
)

// Ported from the tests of src/analysis/triage_report.rs. A Rust frame's
// symbol is the Go frame's Label.

type faultSpec struct {
	ip     uint64
	symbol string
	driver string
}

func testBugcheck(code uint32, args [4]uint64, fault *faultSpec) *bugchecks.BugcheckAnalysis {
	analysis := &bugchecks.BugcheckAnalysis{
		Code:       code,
		Name:       fmt.Sprintf("BUGCHECK_%08X", code),
		TrapFrames: []bugchecks.BugcheckTrapFrame{},
		Source:     ptr("synthetic test"),
	}
	for _, value := range args {
		analysis.Args = append(analysis.Args, bugchecks.BugcheckArg{Value: value})
	}
	if fault != nil {
		var driver *string
		if fault.driver != "" {
			driver = ptr(fault.driver)
			analysis.Driver = ptr(fault.driver)
		}
		analysis.Fault = &bugchecks.BugcheckFault{IP: fault.ip, Symbol: fault.symbol, Driver: driver}
	}
	return analysis
}

func testStatus(rip *uint64) RunStatus {
	return RunStatus{CurrentThread: "p0.1", Rip: rip}
}

func testDumpInfo() *dmp.DmpInfo {
	return &dmp.DmpInfo{
		DirectoryTableBase: 0x1ad000,
		BugCheckCode:       0x50,
		BugCheckParameters: [4]uint64{1, 2, 3, 4},
		Context:            dmp.EmptyRegisterFile(arch.Amd64),
		NumberProcessors:   2,
		IsTriage:           true,
		TriageDrivers: []dmp.TriageDriver{{
			Name:          "sample.sys",
			Base:          0xffff_f800_1000_0000,
			Size:          0x4000,
			TimeDateStamp: 0x1234,
		}},
		Exception: &dmp.DmpException{
			Code:       0xc0000005,
			Address:    0xffff_f800_1000_1234,
			Parameters: []uint64{0, 0xdeadbeef},
		},
		SystemInfo: &dmp.DmpSystemInfo{
			MajorVersion:     10,
			MinorVersion:     22621,
			SystemTime:       133_000_000_000_000_000,
			SystemUpTime:     90_000_000,
			ProductType:      1,
			SuiteMask:        0x110,
			MachineImageType: 0x8664,
			ServicePackBuild: 42,
		},
		UnloadedDrivers: []dmp.UnloadedDriver{{
			Name:         "old.sys",
			StartAddress: 0xffff_f800_2000_0000,
			EndAddress:   0xffff_f800_2000_3000,
		}},
		TriageProcessSnapshot: []byte{1, 2},
		TriageThreadSnapshot:  []byte{3, 4},
		TriagePrcbInfo: &dmp.TriagePrcbInfo{
			CurrentThread:   0xffff_8000_1234_0000,
			ProcessorNumber: 1,
			Mhz:             3600,
			CpuType:         6,
			VendorString:    "GenuineIntel",
		},
		BrokenDriver:         ptr("sample.sys"),
		TriageOverflowed:     true,
		TriageSignatureValid: true,
		KernBase:             ptr(uint64(0xffff_f800_0000_0000)),
	}
}

func module(name string, baseAddress uint64, size uint32) guest.ModuleInfo {
	return guest.NewModuleInfo(name, base.VirtAddr(baseAddress), size)
}

func frameWith(ip uint64, label string, source unwind.FrameSource) unwind.StackFrame {
	return unwind.StackFrame{SP: 0x8000, IP: ip, Label: label, Source: source}
}

func frame(ip uint64, label string) unwind.StackFrame {
	return frameWith(ip, label, unwind.SourceUnwind)
}

func trace(frames ...unwind.StackFrame) *unwind.StackTrace {
	return &unwind.StackTrace{Frames: frames}
}

func TestLiveReportHasNoDumpMetadataAndMatchesRecordedAddresses(t *testing.T) {
	modules := []guest.ModuleInfo{module("fault.sys", 0x1000, 0x100), module("other.sys", 0x3000, 0x100)}
	report := assemble(testStatus(ptr(uint64(0x1040))), nil,
		trace(frameWith(0x1040, "fault!dispatch", unwind.SourceCurrent)), modules, nil, nil)

	if report.Exception != nil || report.SystemInfo != nil || len(report.UnloadedDrivers) != 0 {
		t.Fatalf("a report without a dump has dump metadata: %+v", report)
	}
	if report.TriageOverflowed != nil {
		t.Fatalf("triage_overflowed = %v, want nil", *report.TriageOverflowed)
	}
	if !report.LoadedModuleIsRelevant(&report.Modules[0]) || report.LoadedModuleIsRelevant(&report.Modules[1]) {
		t.Fatal("relevance does not follow the recorded addresses")
	}
}

func TestRecordedBrokenDriverNameIsDirectlyRelevant(t *testing.T) {
	dump := testDumpInfo()
	report := assemble(testStatus(nil), nil, nil,
		[]guest.ModuleInfo{module(`\SystemRoot\System32\drivers\sample.sys`, 0x5000, 0x100)}, nil, dump)

	if !report.LoadedModuleIsRelevant(&report.Modules[0]) {
		t.Fatal("the broken driver's module is not relevant")
	}
	if report.UnloadedDriverIsRelevant(&report.UnloadedDrivers[0]) {
		t.Fatal("an unrelated unloaded driver is relevant")
	}
}

func TestFailureSignatureIsStableAcrossAddressesAndSymbolOffsets(t *testing.T) {
	first := assemble(testStatus(ptr(uint64(0x1010))),
		testBugcheck(0x50, [4]uint64{}, &faultSpec{0x1010, "Sample!Dispatch+0x10", "sample.sys"}),
		nil, []guest.ModuleInfo{module("sample.sys", 0x1000, 0x100)}, nil, nil)
	second := assemble(testStatus(ptr(uint64(0x9010))),
		testBugcheck(0x50, [4]uint64{}, &faultSpec{0x9010, "sample!dispatch+0x88", "sample.sys"}),
		nil, []guest.ModuleInfo{module("sample.sys", 0x9000, 0x100)}, nil, nil)

	a, b := first.FailureSignature, second.FailureSignature
	if !slices.Equal(a.Components, b.Components) {
		t.Fatalf("components differ: %v vs %v", a.Components, b.Components)
	}
	if a.Bucket != "bugcheck:00000050|symbol:sample!dispatch" || a.Bucket != b.Bucket {
		t.Fatalf("buckets %q, %q", a.Bucket, b.Bucket)
	}
	if a.Source != SignatureBugcheckFault {
		t.Fatalf("source = %s", a.Source)
	}
}

func TestFailureSignatureBucketsByFaultModuleWhenTheDriverHasNoSymbols(t *testing.T) {
	// A bugcheck stop sits at nt!DbgBreakPointWithStatus; a fault in a
	// driver without a PDB (myfault+0x1730) must still bucket by that
	// driver, not by the break-in instruction every crash shares.
	report := assemble(testStatus(ptr(uint64(0xffff_f800_0010_dfb0))),
		testBugcheck(0xd1, [4]uint64{}, &faultSpec{0xffff_f809_d337_1730, "myfault+0x1730", "myfault.sys"}),
		trace(frameWith(0xffff_f800_0010_dfb0, "nt!DbgBreakPointWithStatus", unwind.SourceCurrent)),
		[]guest.ModuleInfo{
			module("ntoskrnl.exe", 0xffff_f800_0000_0000, 0x100_0000),
			module("myfault.sys", 0xffff_f809_d337_0000, 0xb000),
		}, nil, nil)
	signature := report.FailureSignature
	if signature.Bucket != "bugcheck:000000d1|module:myfault" {
		t.Fatalf("bucket = %q", signature.Bucket)
	}
	if signature.Source != SignatureBugcheckFault {
		t.Fatalf("source = %s", signature.Source)
	}
}

func TestFailureSignatureDoesNotPromoteAnUnrelatedDeepNonKernelFrame(t *testing.T) {
	report := assemble(testStatus(ptr(uint64(0x1040))), testBugcheck(0x50, [4]uint64{}, nil),
		trace(
			frameWith(0x1040, "nt!KiPageFault+0x10", unwind.SourceCurrent),
			frame(0x3040, "thirdparty!Worker+0x20"),
		),
		[]guest.ModuleInfo{module("ntoskrnl.exe", 0x1000, 0x100), module("thirdparty.sys", 0x3000, 0x100)},
		nil, nil)

	signature := report.FailureSignature
	if signature.Source != SignatureCurrentInstruction {
		t.Fatalf("source = %s", signature.Source)
	}
	if signature.Symbol == nil || *signature.Symbol != "nt!kipagefault" {
		t.Fatalf("symbol = %v", signature.Symbol)
	}
	if strings.Contains(signature.Bucket, "thirdparty") {
		t.Fatalf("bucket = %q", signature.Bucket)
	}
}

const (
	ntBase     uint64 = 0xffff_f800_0000_0000
	driverBase uint64 = 0xffff_f800_1000_0000
)

func bugcheckCallbackStack() *unwind.StackTrace {
	return trace(
		frame(driverBase+0x10cf, "pvpanic+0x10cf"),
		frame(ntBase+0x358643, "nt!KiScanBugCheckCallbackList+0x9b"),
		frame(ntBase+0x357206, "nt!KeBugCheck2+0xd36"),
		frame(ntBase+0x22fc57, "nt!KeBugCheckEx+0x107"),
		frame(ntBase+0x245529, "nt!KiBugCheckDispatch+0x69"),
		frame(ntBase+0x23f5dc, "nt!KiDoubleFaultAbort+0x31c"),
	)
}

func TestBugcheckCallbacksAreTrimmedToKebugcheckex(t *testing.T) {
	stack := bugcheckCallbackStack()
	trimBugcheckCallbacks(stack)
	var labels []string
	for _, frame := range stack.Frames {
		labels = append(labels, frame.Label)
	}
	want := []string{"nt!KeBugCheckEx+0x107", "nt!KiBugCheckDispatch+0x69", "nt!KiDoubleFaultAbort+0x31c"}
	if !slices.Equal(labels, want) {
		t.Fatalf("frames = %v, want %v", labels, want)
	}

	// A stack that already starts at KeBugCheckEx, as in a dump Windows
	// wrote, or that never entered KeBugCheck2, is kept.
	stack = bugcheckCallbackStack()
	stack.Frames = slices.Delete(stack.Frames, 2, 3)
	trimBugcheckCallbacks(stack)
	if len(stack.Frames) != 5 {
		t.Fatalf("%d frames, want 5", len(stack.Frames))
	}
}

func TestABugcheckCallbackIsNeitherTheSignatureNorTheCulprit(t *testing.T) {
	stack := bugcheckCallbackStack()
	trimBugcheckCallbacks(stack)
	report := assemble(testStatus(ptr(driverBase+0x10cf)), testBugcheck(0x7f, [4]uint64{8, 0, 0, 0}, nil),
		stack, []guest.ModuleInfo{module("ntoskrnl.exe", ntBase, 0x100_0000), module("pvpanic.sys", driverBase, 0x1_0000)},
		nil, nil)

	if current, ok := report.currentInstruction(); !ok || current != ntBase+0x22fc57 {
		t.Fatalf("current instruction = %#x, %v", current, ok)
	}
	signature := report.FailureSignature
	if signature.Bucket != "bugcheck:0000007f|symbol:nt!kebugcheckex" {
		t.Fatalf("bucket = %q", signature.Bucket)
	}
	if signature.Source != SignatureCurrentInstruction {
		t.Fatalf("source = %s", signature.Source)
	}
	if report.Culprit != nil {
		t.Fatalf("culprit = %+v", report.Culprit)
	}
}

func TestRecordedBrokenDriverProducesHighConfidenceWithExplicitEvidence(t *testing.T) {
	dump := testDumpInfo()
	report := assemble(testStatus(nil), nil, nil, []guest.ModuleInfo{dump.TriageDrivers[0].ToModuleInfo()}, nil, dump)

	culprit := report.Culprit
	if name, ok := culprit.Module(); !ok || name != "sample.sys" {
		t.Fatalf("module = %q, %v", name, ok)
	}
	if culprit.Confidence != ConfidenceHigh {
		t.Fatalf("confidence = %s", culprit.Confidence)
	}
	if culprit.Evidence[0].Kind != EvidenceRecordedBrokenDriver {
		t.Fatalf("evidence = %+v", culprit.Evidence)
	}
}

func TestKernelFrameAloneIsNotACulprit(t *testing.T) {
	report := assemble(testStatus(ptr(uint64(0x1040))),
		testBugcheck(0x50, [4]uint64{}, &faultSpec{0x1040, "nt!KiPageFault", "ntoskrnl.exe"}),
		trace(frameWith(0x1040, "nt!KiPageFault", unwind.SourceCurrent)),
		[]guest.ModuleInfo{module("ntoskrnl.exe", 0x1000, 0x100)}, nil, nil)

	if report.Culprit != nil {
		t.Fatalf("culprit = %+v", report.Culprit)
	}
}

func TestVerifierKnownAndUnknownSubcodesAreExplicit(t *testing.T) {
	known := verifierFinding(testBugcheck(0xc4, [4]uint64{0xf6, 0x44, 0xffff_8000_1234_0000, 0xffff_f800_1010_1234}, nil))
	if !known.KnownSubcode {
		t.Fatal("0xc4/0xf6 is not known")
	}
	if known.Addresses[0].Role != "driver instruction" || known.Addresses[0].Address != 0xffff_f800_1010_1234 {
		t.Fatalf("addresses = %+v", known.Addresses)
	}

	unknown := verifierFinding(testBugcheck(0xc4, [4]uint64{0xdead, 1, 2, 3}, nil))
	if unknown.KnownSubcode {
		t.Fatal("0xc4/0xdead is known")
	}
	if !strings.Contains(unknown.SubcodeDescription, "0xdead") {
		t.Fatalf("description = %q", unknown.SubcodeDescription)
	}
}

func powerModules() []guest.ModuleInfo {
	return []guest.ModuleInfo{module("ntoskrnl.exe", ntBase, 0x10_0000), module("stuck.sys", driverBase, 0x1_0000)}
}

func powerFailure(subtype uint64, culprit string) PowerFailure {
	failure := PowerFailure{Subtype: subtype, Notes: []string{}}
	if culprit != "" {
		failure.Culprit = &PowerCulprit{
			Driver: DeviceDriver{
				DriverObject: 0xffff_9000_0000_2000,
				Name:         `\Driver\stuck`,
				DriverStart:  driverBase,
				Module:       ptr(culprit),
			},
			Device: 0xffff_9000_0000_1000,
			Reason: "holds the blocked power IRP",
		}
	}
	return failure
}

// powerReport is a 0x9F report as BuildKernel completes it: the power
// finding given, then the signature and culprit worked out again with it.
func powerReport(subtype uint64, finding PowerFailureFinding) *TriageReport {
	report := assemble(testStatus(ptr(ntBase+0x100)), testBugcheck(0x9f, [4]uint64{subtype, 0, 0, 0}, nil),
		trace(frame(ntBase+0x100, "nt!KeBugCheckEx"), frame(ntBase+0x200, "nt!PopIrpWatchdogBugcheck+0x1f0")),
		powerModules(), nil, nil)
	report.Power = &finding
	report.FailureSignature = failureSignature(report)
	report.Culprit = culpritAttribution(report)
	return report
}

func TestA0x9fIsBucketedOnTheDriverItNamesNotTheWatchdogStack(t *testing.T) {
	report := powerReport(3, PowerFailureFinding{Failure: powerFailure(3, "stuck.sys")})

	signature := report.FailureSignature
	if signature.Bucket != "bugcheck:0000009f|subtype:3|module:stuck" {
		t.Fatalf("bucket = %q", signature.Bucket)
	}
	if signature.Source != SignaturePowerFailureDriver {
		t.Fatalf("source = %s", signature.Source)
	}
	culprit := report.Culprit
	if name, ok := culprit.Module(); !ok || name != "stuck.sys" {
		t.Fatalf("module = %q, %v", name, ok)
	}
	if culprit.Confidence != ConfidenceHigh || culprit.Evidence[0].Kind != EvidencePowerFailureDriver {
		t.Fatalf("culprit = %+v", culprit)
	}
	if address := culprit.Evidence[0].Address; address == nil || *address != 0xffff_9000_0000_1000 {
		t.Fatalf("address = %v", address)
	}
}

func TestA0x9f0x4SuspectsTheFirstDriverOnThePnpLockOwnersStack(t *testing.T) {
	owner := trace(
		frame(ntBase+0x300, "nt!KeWaitForSingleObject+0x846"),
		frame(driverBase+0x1234, "stuck!WaitForDevice+0x40"),
		frame(ntBase+0x400, "nt!IopfCallDriver+0x53"),
	)
	report := powerReport(4, PowerFailureFinding{
		Failure: powerFailure(4, ""),
		Threads: []PowerFailureThread{{
			Role:   PowerThreadRole{Kind: PowerThreadPnpLockOwner},
			Thread: 0xffff_9000_0000_3000,
			Stack:  owner,
		}},
	})

	culprit := report.Culprit
	if name, ok := culprit.Module(); !ok || name != "stuck.sys" {
		t.Fatalf("module = %q, %v", name, ok)
	}
	if culprit.Confidence != ConfidenceMedium || culprit.Evidence[0].Kind != EvidencePnpLockOwnerStack {
		t.Fatalf("culprit = %+v", culprit)
	}
	if address := culprit.Evidence[0].Address; address == nil || *address != driverBase+0x1234 {
		t.Fatalf("address = %v", address)
	}
	// Only a driver the parameters name buckets the failure.
	if bucket := report.FailureSignature.Bucket; bucket != "bugcheck:0000009f|subtype:4|symbol:nt!kebugcheckex" {
		t.Fatalf("bucket = %q", bucket)
	}
}

const (
	appBase        uint64 = 0x1_4000_0000
	kernelbaseBase uint64 = 0x7ff9_4000_0000
	jitTableStart  uint64 = 0x7ff8_9b6c_0020
	jitTableEnd    uint64 = 0x7ff8_9b74_0000
)

// userReport is a user-dump report whose exception was raised at
// frames[0], with the frame analysis BuildUser makes.
func userReport(frames ...unwind.StackFrame) *TriageReport {
	modules := []guest.ModuleInfo{module("app.exe", appBase, 0x10_0000), module("KERNELBASE.dll", kernelbaseBase, 0x40_0000)}
	owner := func(address uint64) CodeOwner {
		if module := moduleForAddress(modules, address); module != nil {
			return CodeOwner{Kind: CodeOwnerModule, Name: module.Name, System: IsUserSystemModule(module.Name)}
		}
		return CodeOwner{Kind: CodeOwnerDynamicCode, TableStart: jitTableStart, TableEnd: jitTableEnd}
	}
	stack := trace(frames...)
	address := stack.Frames[0].IP
	blamed := BlamedFrame(stack, 0, owner)
	var caller *UserFrame
	if blamed != nil {
		caller = ModuleCaller(stack, blamed, owner)
	}
	exception := &UserExceptionFinding{
		Code:          0xE06D_7363,
		Kind:          ExceptionCpp,
		Name:          "C++ exception",
		Flags:         1,
		FlagNames:     []string{},
		Address:       address,
		Label:         stack.Frames[0].Label,
		AddressOwner:  owner(address),
		Parameters:    []ExceptionParameter{},
		ThreadID:      0x1a2c,
		Thread:        "1f40.1a2c",
		FaultingFrame: ptr(0),
		BlamedFrame:   blamed,
		ModuleCaller:  caller,
	}
	report := assemble(testStatus(nil), nil, stack, modules, nil, nil)
	report.User = &UserDumpTriage{
		Process: UserProcessSummary{
			Name:         ptr("app.exe"),
			Pid:          ptr(uint32(0x1f40)),
			Arch:         arch.Amd64,
			MajorVersion: 10,
			BuildNumber:  26200,
			Threads:      1,
			Modules:      2,
		},
		Exception:          exception,
		ExceptionRegisters: []RegisterValue{},
	}
	report.FailureSignature = UserFailureSignature(report)
	report.Culprit = UserCulpritAttribution(report)
	return report
}

func TestAUserRaiseBucketsAndBlamesTheCallerOutsideTheSystemModules(t *testing.T) {
	report := userReport(
		frameWith(kernelbaseBase+0x1000, "kernelbase!RaiseException+0x8a", unwind.SourceCurrent),
		frame(appBase+0x2040, "app!Parse+0x40"),
	)

	signature := report.FailureSignature
	if signature.Bucket != "exception:e06d7363|symbol:app!parse" {
		t.Fatalf("bucket = %q", signature.Bucket)
	}
	if signature.Source != SignatureFirstNonSystemFrame {
		t.Fatalf("source = %s", signature.Source)
	}
	culprit := report.Culprit
	if name, ok := culprit.Module(); !ok || name != "app.exe" {
		t.Fatalf("module = %q, %v", name, ok)
	}
	if culprit.Confidence != ConfidenceMedium || culprit.Evidence[0].Kind != EvidenceFirstNonSystemFrame {
		t.Fatalf("culprit = %+v", culprit)
	}
	if address := culprit.Evidence[0].Address; address == nil || *address != appBase+0x2040 {
		t.Fatalf("address = %v", address)
	}
}

func TestAUserFaultInTheApplicationIsBlamedOnTheExceptionAddress(t *testing.T) {
	report := userReport(frameWith(appBase+0x10, "app!Write+0x10", unwind.SourceCurrent))

	signature := report.FailureSignature
	if signature.Bucket != "exception:e06d7363|symbol:app!write" {
		t.Fatalf("bucket = %q", signature.Bucket)
	}
	if signature.Source != SignatureExceptionAddress {
		t.Fatalf("source = %s", signature.Source)
	}
	if kind := report.Culprit.Evidence[0].Kind; kind != EvidenceExceptionAddress {
		t.Fatalf("evidence = %s", kind)
	}
}

func TestAUserRaiseFromJitCodeBlamesThatCodeAndBucketsOnTheRaise(t *testing.T) {
	report := userReport(
		frameWith(kernelbaseBase+0x1000, "kernelbase!RaiseException+0x8a", unwind.SourceCurrent),
		frame(0x7ff8_9b6c_6a48, "0x7ff89b6c6a48"),
		frame(0x7ff8_9b6c_6914, "0x7ff89b6c6914"),
		frame(appBase+0x2040, "app!Main+0x40"),
	)

	// The JIT frame is the caller: the application frame further out is
	// not promoted over it, only named as what called into it.
	culprit := report.Culprit
	if _, ok := culprit.Module(); ok {
		t.Fatalf("culprit names a module: %+v", culprit.Subject)
	}
	if culprit.Confidence != ConfidenceLow {
		t.Fatalf("confidence = %s", culprit.Confidence)
	}
	if culprit.Subject.Kind != SubjectDynamicCode {
		t.Fatal("expected a dynamic-code culprit")
	}
	code := culprit.Subject.DynamicCode
	if code.Address != 0x7ff8_9b6c_6a48 || code.TableStart != jitTableStart || code.TableEnd != jitTableEnd {
		t.Fatalf("code = %+v", code)
	}
	if code.Caller == nil || code.Caller.Index != 3 {
		t.Fatalf("caller = %+v", code.Caller)
	}
	signature := report.FailureSignature
	if signature.Bucket != "exception:e06d7363|symbol:kernelbase!raiseexception" {
		t.Fatalf("bucket = %q", signature.Bucket)
	}
	if signature.Source != SignatureExceptionAddress {
		t.Fatalf("source = %s", signature.Source)
	}
}

func TestAUserCulpritFoundByScanningHasLowConfidenceAndASymbollessOneBucketsByModule(t *testing.T) {
	report := userReport(
		frameWith(kernelbaseBase+0x1000, "kernelbase!RaiseException+0x8a", unwind.SourceCurrent),
		frameWith(appBase+0x2040, "app+0x2040", unwind.SourceScan),
	)

	if report.Culprit.Confidence != ConfidenceLow {
		t.Fatalf("confidence = %s", report.Culprit.Confidence)
	}
	if bucket := report.FailureSignature.Bucket; bucket != "exception:e06d7363|module:app" {
		t.Fatalf("bucket = %q", bucket)
	}
}

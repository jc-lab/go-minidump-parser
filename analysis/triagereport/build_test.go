package triagereport

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// Go additions: the builders, which take the inputs ntoseye reads from its
// Session, end to end.

func TestBuildKernelAnalyzesTheDumpHeaderWithoutSymbols(t *testing.T) {
	const faultIP = 0xffff_f809_d337_1730
	dump := &dmp.DmpInfo{
		BugCheckCode:       0xd1,
		BugCheckParameters: [4]uint64{0, 2, 0, faultIP},
		Context:            dmp.EmptyRegisterFile(arch.Amd64),
		SystemInfo:         &dmp.DmpSystemInfo{MachineImageType: 0x8664},
	}
	modules := []guest.ModuleInfo{
		module("ntoskrnl.exe", 0xffff_f800_0000_0000, 0x100_0000),
		module("myfault.sys", 0xffff_f809_d337_0000, 0xb000),
	}
	report := BuildKernel(KernelInput{
		Dump:          dump,
		Modules:       modules,
		Backtrace:     trace(frameWith(0xffff_f800_0010_dfb0, "nt!KeBugCheckEx", unwind.SourceCurrent)),
		CurrentThread: "0",
		Warnings:      []string{"kernel modules: partial"},
	})

	bugcheck := report.Bugcheck
	if bugcheck == nil || bugcheck.Fault == nil || bugcheck.Fault.IP != faultIP {
		t.Fatalf("bugcheck = %+v", bugcheck)
	}
	if bugcheck.Fault.Symbol != "myfault+0x1730" || bugcheck.Driver == nil || *bugcheck.Driver != "myfault.sys" {
		t.Fatalf("fault = %+v, driver %v", bugcheck.Fault, bugcheck.Driver)
	}
	if bugcheck.Source == nil || *bugcheck.Source != "dump header" {
		t.Fatalf("source = %v", bugcheck.Source)
	}
	signature := report.FailureSignature
	if signature.Bucket != "bugcheck:000000d1|module:myfault" {
		t.Fatalf("bucket = %q", signature.Bucket)
	}
	if signature.RVA == nil || *signature.RVA != 0x1730 {
		t.Fatalf("rva = %v", signature.RVA)
	}
	if name, ok := report.Culprit.Module(); !ok || name != "myfault.sys" {
		t.Fatalf("culprit = %+v", report.Culprit)
	}
	if report.Status.Rip == nil || *report.Status.Rip != 0xffff_f800_0010_dfb0 {
		t.Fatalf("rip = %v", report.Status.Rip)
	}
	if len(report.Blackboxes) != 4 || report.Blackboxes[0].State.Kind != BlackboxAbsent {
		t.Fatalf("blackboxes = %+v", report.Blackboxes)
	}
	if len(report.Warnings) != 1 {
		t.Fatalf("warnings = %v", report.Warnings)
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"backtrace":[{`, `"kind":"absent"`, `"subject":{"kind":"module","module":"myfault.sys"}`, `"confidence":"`} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("JSON lacks %s: %s", key, encoded)
		}
	}
}

func TestBuildKernelTakesAnUnexpectedTrapsFaultFromTheStack(t *testing.T) {
	machineFrame := uint64(0xffff_8000_0000_9000)
	interrupted := frame(driverBase+0x40, "pvpanic+0x40")
	interrupted.MachineFrame = &machineFrame
	report := BuildKernel(KernelInput{
		Dump: &dmp.DmpInfo{
			BugCheckCode:       0x7f,
			BugCheckParameters: [4]uint64{8, 0, 0, 0},
			Context:            dmp.EmptyRegisterFile(arch.Amd64),
		},
		Modules: []guest.ModuleInfo{module("ntoskrnl.exe", ntBase, 0x100_0000), module("pvpanic.sys", driverBase, 0x1_0000)},
		Backtrace: trace(
			frameWith(ntBase+0x100, "nt!KeBugCheckEx", unwind.SourceCurrent),
			frame(ntBase+0x200, "nt!KiDoubleFaultAbort+0x31c"),
			interrupted,
		),
	})
	fault := report.Bugcheck.Fault
	if fault == nil || fault.IP != driverBase+0x40 || fault.Driver == nil || *fault.Driver != "pvpanic.sys" {
		t.Fatalf("fault = %+v", fault)
	}
	if bucket := report.FailureSignature.Bucket; bucket != "bugcheck:0000007f|module:pvpanic" {
		t.Fatalf("bucket = %q", bucket)
	}
}

func TestBuildUserDecodesTheExceptionOfAGivenStack(t *testing.T) {
	const appBase = 0x1_4000_0000
	contextError := "the record is truncated"
	info := &userdump.UserDumpInfo{
		Arch:      arch.Amd64,
		ProcessID: ptr(uint32(0x1f40)),
		Threads:   []userdump.UserThreadInfo{{Tid: 0x1a2c, Name: ptr("worker")}},
		Modules:   []userdump.UserModule{{Base: appBase, Size: 0x10_0000, Path: `C:\app\app.exe`}},
		Exception: &userdump.UserException{
			ThreadID:     0x1a2c,
			Code:         0xc0000005,
			Address:      appBase + 0x10,
			Parameters:   []uint64{1, 0x10},
			ContextError: &contextError,
		},
	}
	report := BuildUser(UserInput{
		Info:      info,
		Backtrace: trace(frameWith(appBase+0x10, "app+0x10", unwind.SourceCurrent)),
	})

	exception := report.User.Exception
	if exception.Summary == nil || *exception.Summary != "write to 0x10" {
		t.Fatalf("summary = %v", exception.Summary)
	}
	if exception.FaultingFrame == nil || *exception.FaultingFrame != 0 || exception.BlamedFrame == nil {
		t.Fatalf("frames = %v, %+v", exception.FaultingFrame, exception.BlamedFrame)
	}
	if exception.Label != "app+0x10" || exception.Symbol != nil || exception.Thread != "1f40.1a2c" {
		t.Fatalf("exception = %+v", exception)
	}
	if report.User.StackThread == nil || report.User.StackThread.Source != StackExceptionContext {
		t.Fatalf("stack thread = %+v", report.User.StackThread)
	}
	if bucket := report.FailureSignature.Bucket; bucket != "exception:c0000005|module:app" {
		t.Fatalf("bucket = %q", bucket)
	}
	if name, ok := report.Culprit.Module(); !ok || name != "app.exe" {
		t.Fatalf("culprit = %+v", report.Culprit)
	}
	if len(report.Warnings) != 1 || !strings.HasPrefix(report.Warnings[0], "exception registers: ") {
		t.Fatalf("warnings = %v", report.Warnings)
	}
	if _, err := json.Marshal(report); err != nil {
		t.Fatal(err)
	}
}

package collect

import (
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// writeTestMinidump writes an AMD64 minidump whose one thread faulted in
// app.exe with a return address into app.exe on top of its stack.
func writeTestMinidump(t *testing.T) string {
	t.Helper()
	a := arch.Amd64
	m := a.RegisterMap()
	context := make([]byte, a.ContextSize())
	for name, value := range map[string]uint64{"rip": 0x7ff6_1000_1234, "rsp": 0x10_1f00, "rbp": 0x10_1f80} {
		if err := m.WriteU64(name, context, value); err != nil {
			t.Fatal(err)
		}
	}
	flags := a.ContextFlags()
	base.WriteU32(context, flags.Offset, flags.Control|flags.Integer|flags.Segments)

	rsds := append([]byte("RSDS"), make([]byte, 16)...)
	for i := 4; i < 20; i++ {
		rsds[i] = 0x11
	}
	rsds = binary.LittleEndian.AppendUint32(rsds, 3)
	rsds = append(rsds, "app.pdb\x00"...)

	name := "worker"
	process := &userdump.MinidumpProcess{
		System: userdump.MinidumpSystem{
			Arch: a, Major: 10, Minor: 0, Build: 26100, Processors: 4, ProductType: 1,
		},
		TimeDateStamp: 1_760_000_000,
		Pid:           4242,
		Threads: []userdump.MinidumpThread{
			{Tid: 0x99, Teb: 0x7ff_e099},
			{Tid: 0x1234, Teb: 0x7ff_e234, Context: context, Stack: &userdump.AddressRange{Start: 0x10_1f00, End: 0x10_3000}, Name: &name},
		},
		Modules: []userdump.MinidumpModule{{
			Base: 0x7ff6_1000_0000, Size: 0x2_0000, Checksum: 7, TimeDateStamp: 0x5000_0000,
			Path: `C:\app\app.exe`, CodeView: rsds,
		}},
		Memory: []userdump.AddressRange{{Start: 0x10_1000, End: 0x10_3000}},
		Unloaded: []userdump.MinidumpUnloadedModule{{
			Base: 0x7ff6_3000_0000, Size: 0x9000, Checksum: 3, TimeDateStamp: 0x6000_0000, Name: "old.dll",
		}},
		Exception: &userdump.MinidumpException{
			Tid: 0x1234, Code: 0xc000_0005, Address: 0x7ff6_1000_1234, Parameters: []uint64{1, 0xdead},
		},
	}
	path := filepath.Join(t.TempDir(), "collect.dmp")
	_, err := userdump.WriteMinidump(path, process, func(address uint64, page []byte) bool {
		clear(page)
		if address == 0x10_1000 {
			// [rsp] is a return address into app.exe.
			binary.LittleEndian.PutUint64(page[0xf00:], 0x7ff6_1000_2000)
		}
		return true
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAMinidumpReportCarriesModulesPdbIdentityContextsStacksAndFrames(t *testing.T) {
	report, err := CollectFile(writeTestMinidump(t), Options{StackBytes: 0x200})
	if err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != SchemaVersion || report.Dump.Kind != UserDump || report.Dump.Arch != arch.Amd64 {
		t.Fatalf("dump summary %+v", report.Dump)
	}
	if report.Dump.Time == nil || *report.Dump.Time != "2025-10-09T08:53:20Z" {
		t.Fatalf("dump time %v", report.Dump.Time)
	}
	if report.System == nil || report.System.BuildNumber != 26100 || report.System.Product == nil || *report.System.Product != "workstation" {
		t.Fatalf("system %+v", report.System)
	}
	if report.Process == nil || report.Process.Pid == nil || *report.Process.Pid != 4242 {
		t.Fatalf("process %+v", report.Process)
	}

	if len(report.Modules) != 1 || report.ModuleList.Source != FromMinidump {
		t.Fatalf("modules %+v from %+v", report.Modules, report.ModuleList)
	}
	if m := report.Modules[0]; m.ImageFile != "app.exe" || m.ImageKey == nil || *m.ImageKey != "5000000020000" {
		t.Fatalf("image identity %q %v", m.ImageFile, m.ImageKey)
	}
	cv := report.Modules[0].CodeView
	if cv == nil || cv.SymbolServerKey() != "111111111111111111111111111111113" || cv.PdbName() != "app.pdb" {
		t.Fatalf("codeview %+v", cv)
	}
	if len(report.UnloadedModules) != 1 || report.UnloadedModules[0].Name != "old.dll" || report.UnloadedModules[0].Size != 0x9000 {
		t.Fatalf("unloaded %+v", report.UnloadedModules)
	}

	if report.FaultingThread == nil || *report.FaultingThread != 1 {
		t.Fatalf("faulting thread %v", report.FaultingThread)
	}
	idle := report.Threads[0]
	if idle.Context != nil || idle.ContextError == nil || idle.Frames != nil {
		t.Fatalf("a thread without a context has no frames: %+v", idle)
	}
	faulting := report.Threads[1]
	if faulting.ID != "4660" || faulting.Name == nil || *faulting.Name != "worker" || faulting.Teb == nil {
		t.Fatalf("faulting thread %+v", faulting)
	}
	if faulting.Registers["rip"] != 0x7ff6_1000_1234 || faulting.Registers["rsp"] != 0x10_1f00 {
		t.Fatalf("registers %v", faulting.Registers)
	}
	if faulting.Stack == nil || faulting.Stack.Address != 0x10_1f00 || len(faulting.Stack.Bytes) != 0x200 {
		t.Fatalf("the raw stack is Options.StackBytes long: %+v", faulting.Stack)
	}
	if got := binary.LittleEndian.Uint64(faulting.Stack.Bytes); got != 0x7ff6_1000_2000 {
		t.Fatalf("raw stack starts with %#x", got)
	}
	// app.exe's image is not in the dump, so the walk cannot check that a
	// call precedes the return address on the stack, and stops at the
	// first frame (Options.OnDisk would give it the image).
	if len(faulting.Frames) != 1 {
		t.Fatalf("frames %+v", faulting.Frames)
	}
	top := faulting.Frames[0]
	if top.Module == nil || *top.Module != "app.exe" || top.RVA == nil || *top.RVA != 0x1234 || top.Label != "app+0x1234" {
		t.Fatalf("top frame %+v", top)
	}

	e := report.Exception
	if e == nil || e.Code != 0xc000_0005 || e.CodeName == nil || *e.CodeName != "STATUS_ACCESS_VIOLATION" {
		t.Fatalf("exception %+v", e)
	}
	if e.ThreadID == nil || *e.ThreadID != 0x1234 || len(e.Frames) < 1 || e.Frames[0].IP != 0x7ff6_1000_1234 {
		t.Fatalf("exception thread and frames %+v", e)
	}

	triage := report.Triage
	if triage == nil || triage.User == nil || triage.FailureSignature == nil || triage.Modules != nil {
		t.Fatalf("triage %+v", triage)
	}
	if sig := triage.FailureSignature; sig.Module == nil || *sig.Module != "app" || !strings.Contains(sig.Bucket, "c0000005") {
		t.Fatalf("failure signature %+v", sig)
	}

	// The report is JSON as a symbolizer takes it.
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	module := decoded["modules"].([]any)[0].(map[string]any)
	if module["codeview"].(map[string]any)["symbol_server_key"] != "111111111111111111111111111111113" || module["image_key"] != "5000000020000" || module["base"] == nil {
		t.Fatalf("module JSON %v", module)
	}
	thread := decoded["threads"].([]any)[1].(map[string]any)
	if _, ok := thread["context"].(string); !ok {
		t.Fatalf("a context is base64 in JSON: %T", thread["context"])
	}
}

func TestReadStackStopsAtTheFirstUnreadablePage(t *testing.T) {
	memory := sparseMemory{}
	memory.put(0x1000, make([]byte, 0x1000))
	stack := readStack(memory, 0x1ff0, 0x100)
	if stack == nil || len(stack.Bytes) != 0x10 {
		t.Fatalf("stack %+v", stack)
	}
	if readStack(memory, 0x5000, 0x100) != nil {
		t.Fatal("an unreadable stack pointer has no raw stack")
	}
	if readStack(memory, 0x1000, 0) != nil {
		t.Fatal("a zero limit keeps no raw stack")
	}
}

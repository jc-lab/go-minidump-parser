package collect

import (
	"encoding/binary"
	"strings"
	"testing"
	"unsafe"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/backend/debuggerdata"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
)

// triageDump is an AMD64 triage dump (as nt/dmp's tests build one) that
// bugchecked with PAGE_FAULT_IN_NONPAGED_AREA, with one captured block: the
// stack its header context points into.
func triageDump(stackBase uint64, stack []byte) []byte {
	const (
		triageSizeOfDump       = 0x04
		triageDataBlocksOffset = 0x78
		triageDataBlocksCount  = 0x7c
		dataBlockSize          = 16
	)
	h := dmp.Header64{}
	headerSize := int(unsafe.Sizeof(h))
	put32 := func(buf []byte, at uintptr, v uint32) { binary.LittleEndian.PutUint32(buf[at:], v) }
	put64 := func(buf []byte, at uintptr, v uint64) { binary.LittleEndian.PutUint64(buf[at:], v) }

	buf := make([]byte, 0x10000)
	copy(buf, "PAGEDU64")
	put32(buf, unsafe.Offsetof(h.DumpType), uint32(dmp.DumpTypeTriage))
	put32(buf, unsafe.Offsetof(h.BugCheckCode), 0x50)
	for i, p := range []uint64{0xffff_8000_dead_0000, 0, 0xfffff800_1234_5678, 2} {
		put64(buf, unsafe.Offsetof(h.BugCheckCodeParameters)+uintptr(8*i), p)
	}
	put32(buf, unsafe.Offsetof(h.NumberProcessors), 1)
	put32(buf, unsafe.Offsetof(h.MachineImageType), uint32(arch.IMAGE_FILE_MACHINE_AMD64))
	put64(buf, unsafe.Offsetof(h.DirectoryTableBase), 0x1ad000)
	context := unsafe.Offsetof(h.ContextRecordBuffer)
	put32(buf, context+amd64.OffsetContextFlags, amd64.CONTEXT_CONTROL|amd64.CONTEXT_INTEGER)
	put64(buf, context+amd64.OffsetRip, 0xfffff800_1234_5678)
	put64(buf, context+amd64.OffsetRsp, stackBase)

	triage := uintptr(headerSize)
	blocks := uint32(headerSize + 0x80)
	put32(buf, triage+triageDataBlocksOffset, blocks)
	put32(buf, triage+triageDataBlocksCount, 1)
	data := uint32(headerSize + 0x200)
	put64(buf, uintptr(blocks), stackBase)
	put32(buf, uintptr(blocks)+8, data)
	put32(buf, uintptr(blocks)+12, uint32(len(stack)))
	copy(buf[data:], stack)
	put32(buf, triage+triageSizeOfDump, data+uint32(len(stack))-uint32(headerSize)+0x200)
	return buf
}

func TestATriageDumpReportCarriesTheBugcheckAndTheCrashingProcessor(t *testing.T) {
	stack := make([]byte, 0x100)
	binary.LittleEndian.PutUint64(stack, 0xfffff800_0000_1000)
	dump := triageDump(0xffff_f000_0000_0f00, stack)
	// The call stack the triage data captured: from TopOfStack up, apart
	// from the header context's stack pointer.
	headerSize := int(unsafe.Sizeof(dmp.Header64{}))
	binary.LittleEndian.PutUint32(dump[headerSize+0x28:], uint32(headerSize+0x1000))
	binary.LittleEndian.PutUint32(dump[headerSize+0x2c:], 0x40)
	binary.LittleEndian.PutUint64(dump[headerSize+0x48:], 0xffff_f000_0000_2000)
	binary.LittleEndian.PutUint64(dump[headerSize+0x1000:], 0xfffff800_0000_2000)
	report, err := CollectBytes(dump, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if report.Dump.Kind != KernelDump || report.Dump.Type != "Triage" || report.Dump.Arch != arch.Amd64 {
		t.Fatalf("dump %+v", report.Dump)
	}
	if report.Dump.TriageSignatureValid == nil {
		t.Fatal("a triage dump reports its signature check")
	}
	if cs := report.TriageCallStack; cs == nil || cs.Address != 0xffff_f000_0000_2000 || len(cs.Bytes) != 0x40 ||
		binary.LittleEndian.Uint64(cs.Bytes) != 0xfffff800_0000_2000 {
		t.Fatalf("triage call stack %+v", cs)
	}
	b := report.Bugcheck
	if b == nil || b.Code != 0x50 || b.Name != "PAGE_FAULT_IN_NONPAGED_AREA" || len(b.Args) != 4 {
		t.Fatalf("bugcheck %+v", b)
	}
	if b.Fault == nil || b.Fault.IP != 0xfffff800_1234_5678 || b.Fault.Symbol != "0xfffff80012345678" || b.Fault.Driver != nil {
		t.Fatalf("fault %+v", b.Fault)
	}
	if report.ModuleList.Source != FromNothing || report.ModuleList.Error == nil {
		t.Fatalf("module list %+v", report.ModuleList)
	}
	if len(report.Notes) == 0 || !strings.Contains(report.Notes[0], "debugger data") {
		t.Fatalf("notes %q", report.Notes)
	}
	if len(report.Threads) != 1 || report.FaultingThread == nil || *report.FaultingThread != 0 {
		t.Fatalf("threads %+v faulting %v", report.Threads, report.FaultingThread)
	}
	cpu := report.Threads[0]
	if cpu.ID != dmp.BackendThreadID(0) || cpu.Processor == nil || *cpu.Processor != 0 {
		t.Fatalf("processor %+v", cpu)
	}
	if len(cpu.Context) != arch.Amd64.ContextSize() || cpu.Registers["rip"] != 0xfffff800_1234_5678 {
		t.Fatalf("context %d bytes, registers %v", len(cpu.Context), cpu.Registers)
	}
	if cpu.Stack == nil || cpu.Stack.Address != 0xffff_f000_0000_0f00 || len(cpu.Stack.Bytes) != 0x100 {
		t.Fatalf("the raw stack is the captured block: %+v", cpu.Stack)
	}
	if len(cpu.Frames) == 0 || cpu.Frames[0].IP != 0xfffff800_1234_5678 {
		t.Fatalf("frames %+v", cpu.Frames)
	}

	triage := report.Triage
	if triage == nil || triage.Modules != nil || triage.FailureSignature == nil {
		t.Fatalf("triage %+v", triage)
	}
	if triage.Status.CurrentThread != "0" || triage.Backtrace == nil || len(triage.Backtrace.Frames) != len(cpu.Frames) {
		t.Fatalf("triage status %+v backtrace %+v", triage.Status, triage.Backtrace)
	}
	if got := triage.FailureSignature.Bucket; !strings.HasPrefix(got, "bugcheck:00000050") {
		t.Fatalf("bucket %q", got)
	}
}

func TestATriageDumpReportTakesTheDebuggerDataFromItsCopy(t *testing.T) {
	const kdbgAddress, kernBase = 0xfffff800_0040_1060, 0xfffff800_0000_0000
	dump := triageDump(0xffff_f000_0000_0f00, make([]byte, 0x100))
	headerSize := int(unsafe.Sizeof(dmp.Header64{}))
	h := dmp.Header64{}
	binary.LittleEndian.PutUint64(dump[unsafe.Offsetof(h.KdDebuggerDataBlock):], kdbgAddress)
	blob := kdbgBlob(t, kernBase, 0xfffff800_004f_57b0, 0xfffff800_005c_9c40)
	at := headerSize + 0x2000
	copy(dump[at:], blob)
	binary.LittleEndian.PutUint32(dump[headerSize+0x70:], uint32(at))
	binary.LittleEndian.PutUint32(dump[headerSize+0x74:], uint32(len(blob)))

	report, err := CollectBytes(dump, Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := report.DebuggerData
	if d == nil || d.Source != debuggerdata.TriageDumpCopy || d.Address != kdbgAddress || d.KernBase != kernBase ||
		d.PsLoadedModuleList != 0xfffff800_004f_57b0 || d.KiProcessorBlock != 0xfffff800_005c_9c40 {
		t.Fatalf("debugger data %+v", d)
	}
	for _, note := range report.Notes {
		if strings.HasPrefix(note, "debugger data:") {
			t.Fatalf("note %q", note)
		}
	}
	// KiProcessorBlock is not captured: the header context stays the
	// bugcheck processor's, with why the PRCBs gave none.
	if len(report.Notes) == 0 || !strings.Contains(report.Notes[0], "KiProcessorBlock[0]") {
		t.Fatalf("notes %q", report.Notes)
	}
	if report.FaultingThread == nil || report.Threads[*report.FaultingThread].Context == nil {
		t.Fatalf("faulting thread %v", report.FaultingThread)
	}
}

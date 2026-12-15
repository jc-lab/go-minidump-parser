package collect

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/jc-lab/go-minidump-parser/backend/debuggerdata"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
)

// kdbgBlob is a KDDEBUGGER_DATA64 as a kernel (or a triage dump's copy)
// holds it.
func kdbgBlob(t *testing.T, kernBase, psLoadedModuleList, kiProcessorBlock uint64) []byte {
	t.Helper()
	var kd debuggerdata.KdDebuggerData64
	kd.Header.OwnerTag = debuggerdata.KDBG_OWNER_TAG
	kd.Header.Size = uint32(kdDebuggerDataSize)
	kd.KernBase = kernBase
	kd.PsLoadedModuleList = psLoadedModuleList
	kd.KiProcessorBlock = kiProcessorBlock
	kd.OffsetPrcbContext = 0x6c0
	blob, err := binary.Append(nil, binary.LittleEndian, &kd)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func uint64p(v uint64) *uint64 { return &v }

// Not a port (ntoseye reads only a few fields of the copy): a triage dump
// does not capture the block at the header's address, so its embedded copy
// stands in, decoded with the same checks.
func TestATriageDumpsDebuggerDataComesFromItsEmbeddedCopy(t *testing.T) {
	const address, kernBase = 0xfffff801_e9c0_1060, 0xfffff801_e8e0_0000
	info := &dmp.DmpInfo{
		DebuggerDataBlock:  uint64p(address),
		KernBase:           uint64p(kernBase),
		TriageDebuggerData: kdbgBlob(t, kernBase, 0xfffff801_e9cf_57b0, 0xfffff801_e9dc_9c40),
	}
	kd, err := LocateKernelDebuggerData(sparseMemory{}, info)
	if err != nil {
		t.Fatal(err)
	}
	if kd.Source != debuggerdata.TriageDumpCopy || kd.Address != address || !kd.Complete {
		t.Fatalf("located %+v", kd)
	}
	if kd.Data.KernBase != kernBase || kd.Data.PsLoadedModuleList != 0xfffff801_e9cf_57b0 ||
		kd.Data.KiProcessorBlock != 0xfffff801_e9dc_9c40 || kd.Data.OffsetPrcbContext != 0x6c0 {
		t.Fatalf("decoded %+v", kd.Data)
	}

	// The block in memory, where the dump holds it, comes first.
	memory := sparseMemory{}
	memory.put(address, kdbgBlob(t, kernBase, 0x1111, 0x2222))
	kd, err = LocateKernelDebuggerData(memory, info)
	if err != nil || kd.Source != debuggerdata.DumpHeader || kd.Data.PsLoadedModuleList != 0x1111 {
		t.Fatalf("in memory: %+v, %v", kd, err)
	}

	// Without the header's address the copy still decodes, at address 0.
	info.DebuggerDataBlock = nil
	kd, err = LocateKernelDebuggerData(sparseMemory{}, info)
	if err != nil || kd.Source != debuggerdata.TriageDumpCopy || kd.Address != 0 {
		t.Fatalf("without the header's address: %+v, %v", kd, err)
	}
}

func TestACopyThatFailsTheChecksIsNotTaken(t *testing.T) {
	const address = 0xfffff801_e9c0_1060
	good := kdbgBlob(t, 0xfffff801_e8e0_0000, 1, 2)
	for _, tc := range []struct {
		name string
		info dmp.DmpInfo
	}{
		{"another kernel's", dmp.DmpInfo{KernBase: uint64p(0xfffff802_0000_0000), TriageDebuggerData: good}},
		{"untagged", dmp.DmpInfo{TriageDebuggerData: append(append([]byte(nil), good[:0x10]...), make([]byte, len(good)-0x10)...)}},
		{"cut short", dmp.DmpInfo{TriageDebuggerData: good[:0x10]}},
	} {
		tc.info.DebuggerDataBlock = uint64p(address)
		_, err := LocateKernelDebuggerData(sparseMemory{}, &tc.info)
		if !errors.Is(err, base.ErrDebugInfo) || !strings.Contains(err.Error(), "the triage dump's copy") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// No copy: the header's address alone is reported.
	_, err := LocateKernelDebuggerData(sparseMemory{}, &dmp.DmpInfo{DebuggerDataBlock: uint64p(address)})
	if err == nil || strings.Contains(err.Error(), "copy") {
		t.Fatalf("no copy: %v", err)
	}
}

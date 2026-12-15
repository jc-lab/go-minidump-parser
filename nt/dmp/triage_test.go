package dmp

import (
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	"github.com/jc-lab/go-minidump-parser/base"
)

type memRegion struct {
	address uint64
	content []byte
}

// makeTriageDump builds a minimal AMD64 triage dump image: one data block
// per blocks entry, filled from the matching memRegions address.
func makeTriageDump(blocks []TriageBlock, memRegions []memRegion) []byte {
	// DUMP_HEADER64 (0x2000) + TRIAGE_DUMP64 + data
	buf := make([]byte, 0x10000)
	copy(buf, signaturePAGEDU64)
	base.WriteU32(buf, offDumpType, dumpTypeTriage)
	base.WriteU32(buf, offBugCheckCode, 0x50)
	base.WriteU32(buf, offNumberProcessors, 1)
	base.WriteU32(buf, offMachineImageType, uint32(arch.IMAGE_FILE_MACHINE_AMD64))
	base.WriteU64(buf, offDirectoryTableBase, 0x1ad000)
	// Context: set RIP
	base.WriteU64(buf, offContextRecord+amd64.OffsetRip, 0xfffff80012345678)

	// TRIAGE_DUMP64 at 0x2000
	triageBase := header64Size

	// DataBlocksOffset — absolute file offset, right after triage header
	dbOffset := uint32(header64Size + 0x80)
	base.WriteU32(buf, triageBase+triageDataBlocksOffset, dbOffset)
	base.WriteU32(buf, triageBase+triageDataBlocksCount, uint32(len(blocks)))

	dataCursor := uint32(header64Size + 0x200)
	for i, block := range blocks {
		entryOff := int(dbOffset) + i*dataBlockSize
		base.WriteU64(buf, entryOff, block.Address)
		base.WriteU32(buf, entryOff+8, dataCursor)
		base.WriteU32(buf, entryOff+12, block.Size)

		for _, region := range memRegions {
			if region.address == block.Address {
				n := min(len(region.content), int(block.Size))
				copy(buf[dataCursor:int(dataCursor)+n], region.content[:n])
				break
			}
		}
		dataCursor += block.Size
	}

	total := int(dataCursor) - header64Size + 0x200
	base.WriteU32(buf, triageBase+triageSizeOfDump, uint32(total))
	return buf
}

func TestIsTriageDumpDetectsSignatureAndType(t *testing.T) {
	dump := makeTriageDump(nil, nil)
	if !IsTriageDump(dump) {
		t.Error("not detected")
	}

	bad := append([]byte(nil), dump...)
	bad[0] = 'X'
	if IsTriageDump(bad) {
		t.Error("bad signature detected")
	}

	bad = append([]byte(nil), dump...)
	bad[offDumpType] = 0x01
	if IsTriageDump(bad) {
		t.Error("bad type detected")
	}
}

func TestParseTriageExtractsHeaderFields(t *testing.T) {
	dump := makeTriageDump(nil, nil)
	info, blocks, err := ParseTriage(dump)
	if err != nil {
		t.Fatal(err)
	}
	if info.BugCheckCode != 0x50 {
		t.Errorf("bugcheck = %#x", info.BugCheckCode)
	}
	if info.NumberProcessors != 1 {
		t.Errorf("processors = %d", info.NumberProcessors)
	}
	if !info.IsTriage {
		t.Error("not triage")
	}
	if ip := info.Context.InstructionPointer(); ip != 0xfffff80012345678 {
		t.Errorf("ip = %#x", ip)
	}
	if len(blocks) != 0 {
		t.Errorf("blocks = %+v", blocks)
	}
}

func TestDgrtSignatureStateIsReportedNotPrinted(t *testing.T) {
	valid := func(dump []byte) bool {
		info, _, err := ParseTriage(dump)
		if err != nil {
			t.Fatal(err)
		}
		return info.TriageSignatureValid
	}
	dump := makeTriageDump(nil, nil)
	if !valid(dump) {
		t.Error("no ValidOffset: invalid")
	}

	const validOffset = 0x8000
	base.WriteU32(dump, header64Size+triageValidOffset, validOffset)
	copy(dump[validOffset:], "TRGD")
	if !valid(dump) {
		t.Error("intact signature: invalid")
	}

	dump[validOffset] = 'X'
	if valid(dump) {
		t.Error("broken signature: valid")
	}

	// A file cut short before the signature lost it.
	dump = dump[:validOffset+2]
	if valid(dump) {
		t.Error("truncated signature: valid")
	}
}

func TestParseTriageExtractsArm64ContextLayout(t *testing.T) {
	dump := makeTriageDump(nil, nil)
	base.WriteU32(dump, offMachineImageType, uint32(arch.IMAGE_FILE_MACHINE_ARM64))
	ctxBase := offContextRecord
	base.WriteU64(dump, ctxBase+arm64.OffsetPc, 0xffff_0000_0000_1000)
	base.WriteU64(dump, ctxBase+arm64.OffsetSp, 0xffff_0000_1234_5000)
	base.WriteU32(dump, ctxBase+arm64.OffsetBcr0, 0x0000_e9e1)

	info, _, err := ParseTriage(dump)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		want uint64
	}{{"pc", 0xffff_0000_0000_1000}, {"sp", 0xffff_0000_1234_5000}, {"bcr0", 0x0000_e9e1}} {
		if got, ok := info.Context.Read(c.name); !ok || got != c.want {
			t.Errorf("%s = %#x %v, want %#x", c.name, got, ok, c.want)
		}
	}
}

func TestParseTriageBuildsSortedBlockMap(t *testing.T) {
	blkB := TriageBlock{Address: 0x2000, Offset: 0, Size: 0x100}
	blkA := TriageBlock{Address: 0x1000, Offset: 0, Size: 0x80}
	dataA := make([]byte, 0x80)
	dataB := make([]byte, 0x100)
	for i := range dataA {
		dataA[i] = 0xAA
	}
	for i := range dataB {
		dataB[i] = 0xBB
	}

	dump := makeTriageDump([]TriageBlock{blkB, blkA}, []memRegion{{0x2000, dataB}, {0x1000, dataA}})
	_, blocks, err := ParseTriage(dump)
	if err != nil {
		t.Fatal(err)
	}

	if len(blocks) != 2 {
		t.Fatalf("blocks = %+v", blocks)
	}
	if !(blocks[0].Address < blocks[1].Address) {
		t.Errorf("unsorted: %+v", blocks)
	}
	if blocks[0].Address != 0x1000 || blocks[1].Address != 0x2000 {
		t.Errorf("blocks = %+v", blocks)
	}
}

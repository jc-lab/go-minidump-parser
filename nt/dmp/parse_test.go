package dmp

import (
	"testing"
	"unsafe"

	"github.com/jc-lab/go-minidump-parser/base"
)

func fullDump(runPages, declaredPages uint64, filePages int) []byte {
	data := make([]byte, header64Size+filePages*pageSize)
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.Signature)), DUMP_HEADER64_EXPECTED_SIGNATURE)
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.ValidDump)), DUMP_HEADER64_EXPECTED_VALID_DUMP)
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.DumpType)), uint32(DumpTypeFull))

	descriptor := int(unsafe.Offsetof(Header64{}.PhysicalMemoryBlockBuffer))
	base.WriteU32(data, descriptor+int(unsafe.Offsetof(PhysmemDesc{}.NumberOfRuns)), 1)
	base.WriteU64(data, descriptor+int(unsafe.Offsetof(PhysmemDesc{}.NumberOfPages)), declaredPages)
	run := descriptor + int(unsafe.Sizeof(PhysmemDesc{}))
	base.WriteU64(data, run+int(unsafe.Offsetof(PhysmemRun{}.BasePage)), 1)
	base.WriteU64(data, run+int(unsafe.Offsetof(PhysmemRun{}.PageCount)), runPages)
	return data
}

func completeDump(ranges [][2]uint64, totalPages uint64, filePages int) []byte {
	metadataSize := uint64(len(ranges)) * uint64(unsafe.Sizeof(PfnRange{}))
	pageOffset := metadataSize + 0x2020
	fileSize := max(int(pageOffset), header64Size+int(unsafe.Sizeof(FullRdmpHeader64{}))) + filePages*pageSize
	data := make([]byte, fileSize)
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.Signature)), DUMP_HEADER64_EXPECTED_SIGNATURE)
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.ValidDump)), DUMP_HEADER64_EXPECTED_VALID_DUMP)
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.DumpType)), uint32(DumpTypeCompleteMemory))

	header := header64Size
	base.WriteU32(data, header, 0x40)
	base.WriteU32(data, header+4, 0x50_4D_44_52)
	base.WriteU32(data, header+8, 0x50_4D_55_44)
	base.WriteU64(data, header+int(unsafe.Offsetof(RdmpHeader64{}.MetadataSize)), metadataSize)
	base.WriteU64(data, header+int(unsafe.Offsetof(RdmpHeader64{}.FirstPageOffset)), pageOffset)
	base.WriteU64(data, header+int(unsafe.Offsetof(FullRdmpHeader64{}.TotalNumberOfPages)), totalPages)

	rangesOffset := header + int(unsafe.Sizeof(FullRdmpHeader64{}))
	for index, r := range ranges {
		offset := rangesOffset + index*int(unsafe.Sizeof(PfnRange{}))
		base.WriteU64(data, offset, r[0])
		base.WriteU64(data, offset+8, r[1])
	}
	return data
}

func TestFullDumpRejectsPageRunsLargerThanFileData(t *testing.T) {
	data := fullDump(2, 2, 1)
	if _, err := Parse(data); err == nil {
		t.Error("parsed")
	}
}

func TestCompleteDumpRejectsARangeExceedingDeclaredPages(t *testing.T) {
	data := completeDump([][2]uint64{{1, 1}, {2, 2}}, 2, 3)
	if _, err := Parse(data); err == nil {
		t.Error("parsed")
	}
}

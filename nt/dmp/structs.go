package dmp

// On-disk structures for Windows kernel crash dumps. Ported from ntoseye's
// src/nt/dmp/structs.rs, itself adapted from kdmp-parser 0.8.1 (MIT).
//
// The Go structs have C's layout with every padding byte spelled out as a
// blank field, so encoding/binary decodes them from the file and
// unsafe.Offsetof gives the same offsets as Rust's offset_of! (checked in
// structs_test.go).

import (
	"encoding/binary"
	"fmt"

	"github.com/jc-lab/go-minidump-parser/base"
)

// DumpType is a type of kernel crash dump.
//
// Triage dumps (0x4) have no physical-memory map; triage.go handles them.
type DumpType uint32

const (
	// Old dump types from dbgeng.dll.
	DumpTypeFull DumpType = 0x1
	DumpTypeBmp  DumpType = 0x5
	// DumpTypeLiveKernelMemory is a bitmap kernel dump (SDMPDUMP): a
	// bugcheck's kernel or automatic memory dump, or a live kernel dump.
	DumpTypeLiveKernelMemory DumpType = 0x6
	// DumpTypeKernelMemory is produced by .dump /k.
	DumpTypeKernelMemory DumpType = 0x8
	// DumpTypeKernelAndUserMemory is produced by .dump /ka.
	DumpTypeKernelAndUserMemory DumpType = 0x9
	// DumpTypeCompleteMemory is produced by .dump /f.
	DumpTypeCompleteMemory DumpType = 0xa
)

// DumpTypeFromU32 is the dump type value names, or an InvalidDump error.
func DumpTypeFromU32(value uint32) (DumpType, error) {
	switch t := DumpType(value); t {
	case DumpTypeFull, DumpTypeBmp, DumpTypeLiveKernelMemory, DumpTypeKernelMemory,
		DumpTypeKernelAndUserMemory, DumpTypeCompleteMemory:
		return t, nil
	}
	return 0, base.InvalidDump(fmt.Sprintf("unknown dump type %#x", value))
}

func (t DumpType) String() string {
	switch t {
	case DumpTypeFull:
		return "Full"
	case DumpTypeTriage:
		return "Triage"
	case DumpTypeBmp:
		return "Bmp"
	case DumpTypeLiveKernelMemory:
		return "LiveKernelMemory"
	case DumpTypeKernelMemory:
		return "KernelMemory"
	case DumpTypeKernelAndUserMemory:
		return "KernelAndUserMemory"
	case DumpTypeCompleteMemory:
		return "CompleteMemory"
	}
	return fmt.Sprintf("DumpType(%#x)", uint32(t))
}

// ExceptionRecord64 is EXCEPTION_RECORD64.
type ExceptionRecord64 struct {
	ExceptionCode        uint32
	ExceptionFlags       uint32
	ExceptionRecord      uint64
	ExceptionAddress     uint64
	NumberParameters     uint32
	_                    uint32
	ExceptionInformation [15]uint64
}

const (
	DUMP_HEADER64_EXPECTED_SIGNATURE  uint32 = 0x45_47_41_50 // 'EGAP'
	DUMP_HEADER64_EXPECTED_VALID_DUMP uint32 = 0x34_36_55_44 // '46UD'
)

// Header64 is DUMP_HEADER64, with padding derived from nt!IoFillDumpHeader.
//
// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/System/Diagnostics/Debug/struct.DUMP_HEADER64.html#structfield.DumpType
type Header64 struct {
	Signature                 uint32
	ValidDump                 uint32
	MajorVersion              uint32
	MinorVersion              uint32
	DirectoryTableBase        uint64
	PfnDatabase               uint64
	PsLoadedModuleList        uint64
	PsActiveProcessHead       uint64
	MachineImageType          uint32
	NumberProcessors          uint32
	BugCheckCode              uint32
	_                         uint32
	BugCheckCodeParameters    [4]uint64
	VersionUser               [32]byte
	KdDebuggerDataBlock       uint64
	PhysicalMemoryBlockBuffer [700]byte
	_                         uint32
	ContextRecordBuffer       [3_000]byte
	Exception                 ExceptionRecord64
	DumpType                  uint32
	_                         uint32
	RequiredDumpSpace         int64
	SystemTime                int64
	Comment                   [128]byte
	SystemUpTime              int64
	MinidumpFields            uint32
	SecondaryDataState        uint32
	ProductType               uint32
	SuiteMask                 uint32
	WriterStatus              uint32
	_                         uint8
	KdSecondaryVersion        uint8
	_                         [2]byte
	Attributes                uint32
	BootId                    uint32
	_                         [4008]byte
}

const (
	BMPHEADER64_EXPECTED_SIGNATURE  uint32 = 0x50_4D_44_53 // 'PMDS'
	BMPHEADER64_EXPECTED_SIGNATURE2 uint32 = 0x50_4D_44_46 // 'PMDF'
	BMPHEADER64_EXPECTED_VALID_DUMP uint32 = 0x50_4D_55_44 // 'PMUD'
)

// BmpHeader64 is the header of a bitmap dump's page data; the bitmap
// follows it.
type BmpHeader64 struct {
	Signature uint32
	ValidDump uint32
	// Rekall places FirstPage at offset 0x20.
	_ [0x20 - (0x4 + 4)]byte
	// FirstPage is the offset of the first page in the file.
	FirstPage uint64
	// TotalPresentPages is the number of set bits in the bitmap (stored
	// pages).
	TotalPresentPages uint64
	// Pages is the number of PFNs covered by the bitmap, including absent
	// pages.
	Pages uint64
}

// LooksGood reports whether the signature and valid-dump marker are a
// bitmap dump's.
func (h *BmpHeader64) LooksGood() bool {
	return (h.Signature == BMPHEADER64_EXPECTED_SIGNATURE || h.Signature == BMPHEADER64_EXPECTED_SIGNATURE2) &&
		h.ValidDump == BMPHEADER64_EXPECTED_VALID_DUMP
}

// PhysmemRun is PHYSICAL_MEMORY_RUN64.
type PhysmemRun struct {
	BasePage  uint64
	PageCount uint64
}

// PhysmemDesc is PHYSICAL_MEMORY_DESCRIPTOR64; PHYSMEM_RUN Run[1] follows.
type PhysmemDesc struct {
	NumberOfRuns  uint32
	_             uint32
	NumberOfPages uint64
}

const (
	RDMP_HEADER64_EXPECTED_MARKER     uint32 = 0x40
	RDMP_HEADER64_EXPECTED_SIGNATURE  uint32 = 0x50_4D_44_52 // 'PMDR'
	RDMP_HEADER64_EXPECTED_VALID_DUMP uint32 = 0x50_4D_55_44 // 'PMUD'
)

// RdmpHeader64 starts the page data of a kernel or complete memory dump.
type RdmpHeader64 struct {
	Marker          uint32
	Signature       uint32
	ValidDump       uint32
	_               uint32
	MetadataSize    uint64
	FirstPageOffset uint64
}

// LooksGood reports whether the header's markers are right.
func (h *RdmpHeader64) LooksGood() bool {
	return h.Marker == RDMP_HEADER64_EXPECTED_MARKER &&
		h.Signature == RDMP_HEADER64_EXPECTED_SIGNATURE &&
		h.ValidDump == RDMP_HEADER64_EXPECTED_VALID_DUMP &&
		// MetadataSize and FirstPageOffset both start after a fixed
		// prologue, so their deltas must agree. The arithmetic wraps, as
		// Rust's wrapping_sub does.
		h.MetadataSize-0x20 == h.FirstPageOffset-0x20_40
}

// KernelRdmpHeader64 is a kernel memory dump's; PFN ranges follow.
type KernelRdmpHeader64 struct {
	Hdr RdmpHeader64
	_   uint64
	_   uint64
}

// FullRdmpHeader64 is a complete memory dump's; PFN ranges follow.
type FullRdmpHeader64 struct {
	Hdr                RdmpHeader64
	NumberOfRanges     uint32
	_                  uint16
	_                  uint16
	TotalNumberOfPages uint64
}

// PfnRange is a run of pages a kernel or complete memory dump stores.
type PfnRange struct {
	PageFileNumber uint64
	NumberOfPages  uint64
}

// decode reads a T from the start of bytes; ok=false when it is too short.
func decode[T any](bytes []byte) (T, bool) {
	var value T
	if _, err := binary.Decode(bytes, binary.LittleEndian, &value); err != nil {
		return value, false
	}
	return value, true
}

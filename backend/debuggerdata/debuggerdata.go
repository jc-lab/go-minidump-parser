// Package debuggerdata reads the kernel's debugger data block
// (KDDEBUGGER_DATA64, "KDBG"): where it is, and the kernel globals it names,
// without PDBs. Ported from ntoseye's src/backend/debugger_data.rs.
//
// Not ported: the evaluation of memory-manager getters
// (read_counter_from_getter and its x64/A64 helpers), which decodes kernel
// code with the iced-x86 and exarmo disassemblers.
package debuggerdata

import (
	"unsafe"

	"github.com/jc-lab/go-minidump-parser/base"
)

const (
	// KDBG_OWNER_TAG is 'KDBG', the OwnerTag of the kernel's block.
	KDBG_OWNER_TAG uint32 = 0x4742_444b

	kdbgHeaderSize       = int(unsafe.Sizeof(DbgKdDebugDataHeader64{}))
	kdbgOwnerTagOffset   = int(unsafe.Offsetof(DbgKdDebugDataHeader64{}.OwnerTag))
	kdbgRemoteSizeOffset = int(unsafe.Offsetof(DbgKdDebugDataHeader64{}.Size))
	kdbgMaxRemoteSize    = 0x4000
	kdbgListLimit        = 64
)

// KDDEBUGGER_DATA64 is an append-only debugger wire/container ABI. Derive
// offsets from the SDK-sourced definition in structs.go rather than
// maintaining a second numeric copy here.
const (
	kernBaseOffset                 = int(unsafe.Offsetof(KdDebuggerData64{}.KernBase))
	psLoadedModuleListOffset       = int(unsafe.Offsetof(KdDebuggerData64{}.PsLoadedModuleList))
	psActiveProcessHeadOffset      = int(unsafe.Offsetof(KdDebuggerData64{}.PsActiveProcessHead))
	mmNumberOfPhysicalPagesOffset  = int(unsafe.Offsetof(KdDebuggerData64{}.MmNumberOfPhysicalPages))
	mmPageSizeOffset               = int(unsafe.Offsetof(KdDebuggerData64{}.MmPageSize))
	mmTotalCommitLimitOffset       = int(unsafe.Offsetof(KdDebuggerData64{}.MmTotalCommitLimit))
	mmTotalCommittedPagesOffset    = int(unsafe.Offsetof(KdDebuggerData64{}.MmTotalCommittedPages))
	mmAvailablePagesOffset         = int(unsafe.Offsetof(KdDebuggerData64{}.MmAvailablePages))
	mmResidentAvailablePagesOffset = int(unsafe.Offsetof(KdDebuggerData64{}.MmResidentAvailablePages))
	knownPrefixSize                = mmResidentAvailablePagesOffset + 8
)

// MetadataSource is where a piece of kernel metadata came from.
type MetadataSource int

const (
	KdVersion MetadataSource = iota
	KernelSymbol
	DumpHeader
	KernelCode
	// TriageDumpCopy is the copy of the block a triage dump embeds
	// (TRIAGE_DUMP64.DebuggerDataOffset). Go addition.
	TriageDumpCopy
)

func (s MetadataSource) String() string {
	switch s {
	case KdVersion:
		return "KD GetVersion"
	case KernelSymbol:
		return "kernel symbol"
	case DumpHeader:
		return "dump header"
	case KernelCode:
		return "kernel getter code"
	case TriageDumpCopy:
		return "triage dump copy"
	}
	return "unknown"
}

// MarshalText renders the source as its String form.
func (s MetadataSource) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// MetadataValue is a value with where it came from.
type MetadataValue[T any] struct {
	Value  T
	Source MetadataSource
}

// DebuggerDataCandidate is an address that may hold the debugger data block
// or the head of the list of them.
type DebuggerDataCandidate struct {
	Address base.VirtAddr
	Source  MetadataSource
}

// DebuggerDataBlock is a debugger data block found in guest memory: the
// prefix of it this package reads, up to MmResidentAvailablePages, or less
// when the block's own size says it is shorter.
type DebuggerDataBlock struct {
	Address    base.VirtAddr
	Source     MetadataSource
	RemoteSize uint32
	bytes      []byte
}

// KernBase is the kernel's base address, when the block records one.
func (b *DebuggerDataBlock) KernBase() (MetadataValue[base.VirtAddr], bool) {
	return b.pointerAt(kernBaseOffset)
}

func (b *DebuggerDataBlock) PsLoadedModuleList() (MetadataValue[base.VirtAddr], bool) {
	return b.pointerAt(psLoadedModuleListOffset)
}

func (b *DebuggerDataBlock) PsActiveProcessHead() (MetadataValue[base.VirtAddr], bool) {
	return b.pointerAt(psActiveProcessHeadOffset)
}

func (b *DebuggerDataBlock) MmNumberOfPhysicalPagesAddress() (MetadataValue[base.VirtAddr], bool) {
	return b.pointerAt(mmNumberOfPhysicalPagesOffset)
}

func (b *DebuggerDataBlock) MmPageSize() (MetadataValue[uint64], bool) {
	return b.valueAt(mmPageSizeOffset)
}

func (b *DebuggerDataBlock) MmTotalCommitLimitAddress() (MetadataValue[base.VirtAddr], bool) {
	return b.pointerAt(mmTotalCommitLimitOffset)
}

func (b *DebuggerDataBlock) MmTotalCommittedPagesAddress() (MetadataValue[base.VirtAddr], bool) {
	return b.pointerAt(mmTotalCommittedPagesOffset)
}

func (b *DebuggerDataBlock) MmAvailablePagesAddress() (MetadataValue[base.VirtAddr], bool) {
	return b.pointerAt(mmAvailablePagesOffset)
}

func (b *DebuggerDataBlock) pointerAt(offset int) (MetadataValue[base.VirtAddr], bool) {
	value, ok := base.GetU64(b.bytes, offset)
	if !ok || value == 0 {
		return MetadataValue[base.VirtAddr]{}, false
	}
	return MetadataValue[base.VirtAddr]{Value: base.VirtAddr(value), Source: b.Source}, true
}

func (b *DebuggerDataBlock) valueAt(offset int) (MetadataValue[uint64], bool) {
	value, ok := base.GetU64(b.bytes, offset)
	if !ok {
		return MetadataValue[uint64]{}, false
	}
	return MetadataValue[uint64]{Value: value, Source: b.Source}, true
}

// LocateDebuggerDataBlock is the first candidate that holds a debugger data
// block, or whose list (a candidate may be the list head) leads to one, and
// whose kernel base is expectedKernelBase when that is not nil. nil when
// none does.
func LocateDebuggerDataBlock(memory base.MemoryReader, candidates []DebuggerDataCandidate, expectedKernelBase *base.VirtAddr) *DebuggerDataBlock {
	for _, candidate := range candidates {
		if block := parseDebuggerDataBlock(memory, candidate, expectedKernelBase); block != nil {
			return block
		}
		if block := walkDebuggerDataList(memory, candidate, expectedKernelBase); block != nil {
			return block
		}
	}
	return nil
}

func parseDebuggerDataBlock(memory base.MemoryReader, candidate DebuggerDataCandidate, expectedKernelBase *base.VirtAddr) *DebuggerDataBlock {
	header := make([]byte, kdbgHeaderSize)
	if memory.ReadVirtual(candidate.Address, header) != nil {
		return nil
	}
	if base.ReadU32(header, kdbgOwnerTagOffset) != KDBG_OWNER_TAG {
		return nil
	}
	remoteSize := base.ReadU32(header, kdbgRemoteSizeOffset)
	if int(remoteSize) < kdbgHeaderSize || int(remoteSize) > kdbgMaxRemoteSize {
		return nil
	}

	bytes := make([]byte, min(int(remoteSize), knownPrefixSize))
	if memory.ReadVirtual(candidate.Address, bytes) != nil {
		return nil
	}
	block := &DebuggerDataBlock{
		Address:    candidate.Address,
		Source:     candidate.Source,
		RemoteSize: remoteSize,
		bytes:      bytes,
	}
	if expectedKernelBase != nil {
		actual, ok := block.KernBase()
		if !ok || actual.Value != *expectedKernelBase {
			return nil
		}
	}
	return block
}

func walkDebuggerDataList(memory base.MemoryReader, candidate DebuggerDataCandidate, expectedKernelBase *base.VirtAddr) *DebuggerDataBlock {
	current, ok := readPointer(memory, candidate.Address)
	if !ok {
		return nil
	}
	seen := make(map[base.VirtAddr]struct{})
	for range kdbgListLimit {
		if current == 0 || current == candidate.Address {
			break
		}
		if _, dup := seen[current]; dup {
			break
		}
		seen[current] = struct{}{}
		entry := DebuggerDataCandidate{Address: current, Source: candidate.Source}
		if block := parseDebuggerDataBlock(memory, entry, expectedKernelBase); block != nil {
			return block
		}
		if current, ok = readPointer(memory, current); !ok {
			return nil
		}
	}
	return nil
}

func readPointer(memory base.MemoryReader, address base.VirtAddr) (base.VirtAddr, bool) {
	var bytes [8]byte
	if memory.ReadVirtual(address, bytes[:]) != nil {
		return 0, false
	}
	return base.VirtAddr(base.ReadU64(bytes[:], 0)), true
}

package dmp

// Virtual memory over a dump's physical memory: the page-table walk of
// ntoseye's src/base/memory.rs (AddressSpace: virt_to_phys, walk_tables,
// read_bytes), with each architecture's entry format from arch/amd64 and
// arch/arm64 paging.go.
//
// Not ported: the translation cache, range walks (for_each_page), walk
// steps for !pte, page tables and pages the guest trimmed into its
// memory-compression store or a page file, and section-view (prototype
// PTE) pages: these need the kernel's structures, which need PDBs. A page
// in transition (on the standby or modified list) is read from its frame,
// as ntoseye does.

import (
	"errors"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	"github.com/jc-lab/go-minidump-parser/base"
)

// DTBIdentity is the page-table root of an identity address space: one
// whose virtual addresses are the backing store's own addresses, as a
// triage dump's captured memory is keyed by virtual address.
const DTBIdentity uint64 = ^uint64(0)

const (
	ptIndexMask = 0x1FF
	// pfnMask is a page-table entry's physical-address field, bits 51:12,
	// as Windows' software PTEs (transition, ...) store a frame on both
	// architectures.
	pfnMask = 0x000F_FFFF_FFFF_F000
)

// PhysicalReader reads guest physical memory. DmpMem is one.
type PhysicalReader interface {
	ReadPhysical(address base.PhysAddr, buf []byte) error
}

// Residency is whether the page tables map a translated page, or where its
// frame was found instead.
type Residency int

const (
	// Mapped: the page tables map the page.
	Mapped Residency = iota
	// Transition: the leaf is a transition PTE; the frame is on the
	// standby or modified list.
	Transition
)

// Translation is where a virtual address lives in physical memory, and the
// access its mapping grants.
type Translation struct {
	Address uint64
	Large   bool
	User    bool
	// NX is the effective execute-never for the address's half: AMD64 NX,
	// AArch64 PXN for TTBR1 addresses, or AArch64 UXN for TTBR0 addresses.
	NX bool
	// UXN is the AArch64 mapping descriptor's UXN. Always false on AMD64.
	UXN       bool
	Residency Residency
}

// AddressSpace is the virtual memory one page-table root maps, read
// through a PhysicalReader. It implements base.MemoryReader.
type AddressSpace struct {
	backend PhysicalReader
	dtb     uint64
	// kernelDtb is the root kernel VAs walk where the architecture gives
	// them one of their own (AArch64's TTBR1, with dtb the TTBR0 of the
	// user half). Unused on AMD64, where one CR3 covers both halves.
	kernelDtb uint64
	arch      arch.Arch
	paging    paging
	// InvalidPteMask is the guest kernel's InvalidPteMask (L1TF swizzle),
	// undone in a transition PTE whose SwizzleBit is clear. 0 (the
	// default) when it is not known; finding it needs the kernel's
	// symbols.
	InvalidPteMask uint64
}

// NewAddressSpace is the address space rooted at dtb for a. Kernel VAs walk
// kernelDtb where the architecture gives them a root of their own
// (AArch64's TTBR1); one AMD64 CR3 covers both halves. A dtb of
// DTBIdentity maps every address to itself.
func NewAddressSpace(backend PhysicalReader, a arch.Arch, dtb, kernelDtb uint64) *AddressSpace {
	return &AddressSpace{backend: backend, dtb: dtb, kernelDtb: kernelDtb, arch: a, paging: pagingFor(a)}
}

// NewAmd64AddressSpace is an AMD64 address space: one CR3 at dtb covers
// both halves.
func NewAmd64AddressSpace(backend PhysicalReader, dtb uint64) *AddressSpace {
	return NewAddressSpace(backend, arch.Amd64, dtb, dtb)
}

// NewArm64AddressSpace is an AArch64 address space with separate TTBR0
// (user) and TTBR1 (kernel) roots; the walk selects the root from the VA's
// bit 55.
func NewArm64AddressSpace(backend PhysicalReader, ttbr0, ttbr1 uint64) *AddressSpace {
	return NewAddressSpace(backend, arch.Arm64, ttbr0, ttbr1)
}

// Dtb is the page-table root this space walks (TTBR0 on AArch64).
func (s *AddressSpace) Dtb() uint64 { return s.dtb }

// Arch is the architecture whose page tables and pointers this space reads.
func (s *AddressSpace) Arch() arch.Arch { return s.arch }

// ReadPointer is the kernel pointer at va.
func (s *AddressSpace) ReadPointer(va base.VirtAddr) (base.VirtAddr, error) {
	var bytes [8]byte
	size := int(s.arch.PointerSize())
	if err := s.ReadVirtual(va, bytes[:size]); err != nil {
		return 0, err
	}
	return s.arch.DecodePointer(bytes[:]), nil
}

func (s *AddressSpace) readPtEntry(address uint64) (uint64, bool, error) {
	var entry [8]byte
	if err := s.backend.ReadPhysical(base.PhysAddr(address), entry[:]); err != nil {
		if errors.Is(err, base.ErrBadPhysicalAddress) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return base.ReadU64(entry[:], 0), true, nil
}

// rootFor is the page-table root that maps va.
func (s *AddressSpace) rootFor(va uint64) uint64 {
	if s.paging.separateKernelRoot() && s.paging.isKernelAddress(va) {
		return s.kernelDtb
	}
	return s.dtb
}

// VirtToPhys translates va; ok=false when nothing maps it.
func (s *AddressSpace) VirtToPhys(va base.VirtAddr) (Translation, bool, error) {
	if s.dtb == DTBIdentity {
		return Translation{Address: uint64(va), Residency: Mapped}, true, nil
	}
	return s.walkTables(uint64(va))
}

// walkTables walks the tables for va.
func (s *AddressSpace) walkTables(va uint64) (Translation, bool, error) {
	table := s.rootFor(va)
	var path [4]uint64
	for depth := range 4 {
		shift := levelShift(depth)
		index := (va >> shift) & ptIndexMask
		entry, ok, err := s.readPtEntry(table + 8*index)
		if err != nil {
			return Translation{}, false, err
		}
		if !ok {
			// The root, or the table an entry above names, does not read.
			return Translation{}, false, nil
		}
		path[depth] = entry
		kind, frame := s.paging.decodeEntry(depth, entry)
		switch {
		case kind == entryTable:
			table = frame
		case kind == entryLeaf:
			permissions := s.paging.mappingPermissions(path[:depth+1], va)
			offset := va & (1<<shift - 1)
			return Translation{
				Address:   frame + offset,
				Large:     depth != lastLevel,
				User:      permissions.user,
				NX:        permissions.nx,
				UXN:       permissions.uxn,
				Residency: Mapped,
			}, true, nil
		case depth != lastLevel:
			// The table is absent; ntoseye reads one the guest trimmed
			// into its memory-compression store, which needs PDBs.
			return Translation{}, false, nil
		default:
			// A working-set trim leaves the frame in memory with the valid
			// bit clear. The kernel's own debug-memory path reads those,
			// so refusing them here would report memory as gone that the
			// target can still show. ARM64's software PTEs lay out valid,
			// prototype, transition and the frame in the bits AMD64's do.
			if isTransition(entry) {
				pte := unswizzled(entry, s.InvalidPteMask)
				return Translation{
					Address:   pte&pfnMask + va&(base.PageSize-1),
					Residency: Transition,
				}, true, nil
			}
			return Translation{}, false, nil
		}
	}
	panic("the last level maps a page or nothing")
}

// ReadVirtual reads buf from va. A read that cannot complete leaves the
// bytes before the fault in buf and fails with PartialRead (some bytes
// were read) or BadVirtualAddress (none were), or the physical read's
// error.
func (s *AddressSpace) ReadVirtual(address base.VirtAddr, buf []byte) error {
	offset := 0
	for offset < len(buf) {
		currVaddr := address + base.VirtAddr(offset)
		translation, ok, err := s.VirtToPhys(currVaddr)
		if err != nil {
			return err
		}
		if !ok {
			if offset > 0 {
				return base.PartialRead(offset)
			}
			return base.BadVirtualAddress(uint64(currVaddr))
		}

		bytesAvailable := int(base.PageSize - uint64(currVaddr)&(base.PageSize-1))
		chunkSize := min(len(buf)-offset, bytesAvailable)
		if err := s.backend.ReadPhysical(base.PhysAddr(translation.Address), buf[offset:offset+chunkSize]); err != nil {
			return err
		}
		offset += chunkSize
	}
	return nil
}

var _ base.MemoryReader = (*AddressSpace)(nil)

// isTransition reports a Windows transition PTE: the page is still in
// physical memory, on the standby or modified list, but the hardware valid
// bit is clear. A prototype PTE (bit 10) and a page-file PTE store no
// frame, so both are excluded.
func isTransition(entry uint64) bool {
	return entry&1 == 0 && entry&(1<<11) != 0 && entry&(1<<10) == 0
}

// unswizzled is a non-present entry with Windows' L1TF swizzle undone: an
// entry whose SwizzleBit (bit 4) is clear has mask set to point it at no
// real memory, and its frame is the one with mask cleared.
func unswizzled(entry, mask uint64) uint64 {
	if entry&(1<<4) == 0 {
		return entry &^ mask
	}
	return entry
}

// The architecture-neutral view of the two paging.go files, whose types
// are each package's own.

type entryKind int

const (
	entryAbsent entryKind = iota
	entryTable
	entryLeaf
)

const lastLevel = 3

type permissions struct{ user, nx, uxn bool }

type paging interface {
	isKernelAddress(va uint64) bool
	separateKernelRoot() bool
	decodeEntry(depth int, entry uint64) (entryKind, uint64)
	mappingPermissions(path []uint64, va uint64) permissions
}

// levelShift is the lowest address bit the index into the table at depth
// takes; both architectures walk four levels of 512 entries.
func levelShift(depth int) uint { return amd64.Levels[depth].Shift() }

func pagingFor(a arch.Arch) paging {
	if a == arch.Arm64 {
		return arm64Paging{}
	}
	return amd64Paging{}
}

type amd64Paging struct{}

func (amd64Paging) isKernelAddress(va uint64) bool { return amd64.IsKernelAddress(va) }
func (amd64Paging) separateKernelRoot() bool       { return amd64.SeparateKernelRoot() }
func (amd64Paging) decodeEntry(depth int, entry uint64) (entryKind, uint64) {
	e := amd64.DecodeEntry(amd64.Levels[depth], entry)
	switch e.Kind {
	case amd64.Table:
		return entryTable, e.Frame
	case amd64.Leaf:
		return entryLeaf, e.Frame
	}
	return entryAbsent, 0
}
func (amd64Paging) mappingPermissions(path []uint64, va uint64) permissions {
	p := amd64.MappingPermissionsOf(path, va)
	return permissions{p.User, p.NX, p.UXN}
}

type arm64Paging struct{}

func (arm64Paging) isKernelAddress(va uint64) bool { return arm64.IsKernelAddress(va) }
func (arm64Paging) separateKernelRoot() bool       { return arm64.SeparateKernelRoot() }
func (arm64Paging) decodeEntry(depth int, entry uint64) (entryKind, uint64) {
	e := arm64.DecodeEntry(arm64.Levels[depth], entry)
	switch e.Kind {
	case arm64.Table:
		return entryTable, e.Frame
	case arm64.Leaf:
		return entryLeaf, e.Frame
	}
	return entryAbsent, 0
}
func (arm64Paging) mappingPermissions(path []uint64, va uint64) permissions {
	p := arm64.MappingPermissionsOf(path, va)
	return permissions{p.User, p.NX, p.UXN}
}

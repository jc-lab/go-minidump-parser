// Package dmp reads Windows kernel crash dumps (PAGEDU64: full, bitmap,
// kernel/active, complete and triage dumps) without PDBs: the header, the
// bugcheck, the exception, the processors' contexts, the triage data and
// the dump's physical memory, and virtual memory through the page tables
// (or, for a triage dump, the memory it captured).
//
// Ported from ntoseye's src/nt/dmp.rs and src/nt/dmp/*. Of dmp.rs's
// DmpBackend, the DebugBackend trait glue (capabilities, breakpoints,
// execution control, notices as Notice values, the register-map plumbing
// into a session) is not ported; the per-processor contexts, the selection
// of the processor that bugchecked and the header context are (see
// DmpBackend).
package dmp

import (
	"cmp"
	"fmt"
	"slices"
	"sort"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
)

// DumpArch is the architecture a dump header's machine type names, or why
// the dump cannot be read.
func DumpArch(machineType uint32) (arch.Arch, error) {
	name := "Unknown"
	if machineType <= 0xffff {
		if a, ok := arch.FromMachineType(uint16(machineType)); ok {
			return a, nil
		}
		name = arch.MachineName(uint16(machineType))
	}
	return 0, base.UnsupportedArch(fmt.Sprintf("%s crash dump (machine 0x%04x)", name, machineType))
}

// DmpException is the exception a crash dump recorded.
type DmpException struct {
	// Code is the exception code (NTSTATUS).
	Code  uint32 `json:"code"`
	Flags uint32 `json:"flags"`
	// Address is where the exception occurred.
	Address uint64 `json:"address"`
	// Parameters are the exception's ExceptionInformation parameters.
	Parameters []uint64 `json:"parameters"`
}

// CodeName is the code's symbolic name.
func (e *DmpException) CodeName() string { return base.ExceptionCodeName(e.Code) }

// DmpSystemInfo is the system that a crash dump comes from, as the dump
// header records it.
type DmpSystemInfo struct {
	MajorVersion uint32 `json:"major_version"`
	// MinorVersion is the build number.
	MinorVersion uint32 `json:"minor_version"`
	// SystemTime is when the dump was taken (FILETIME), 0 if the dump does
	// not record it.
	SystemTime int64 `json:"system_time"`
	// SystemUpTime is the system uptime, in 100 ns units.
	SystemUpTime int64 `json:"system_up_time"`
	// ProductType is VER_NT_*: 1 workstation, 2 domain controller, 3
	// server.
	ProductType uint32 `json:"product_type"`
	// SuiteMask is the product suite (VER_SUITE_*) bits.
	SuiteMask uint32 `json:"suite_mask"`
	// MachineImageType is the machine type (IMAGE_FILE_MACHINE_*).
	MachineImageType uint32 `json:"machine_image_type"`
	ServicePackBuild uint32 `json:"service_pack_build"`
}

// Machine is I386, AMD64, ARM64, or Unknown.
func (s *DmpSystemInfo) Machine() string {
	if s.MachineImageType > 0xffff {
		return "Unknown"
	}
	return arch.MachineName(uint16(s.MachineImageType))
}

// Product is Workstation, DomainController, Server, or Unknown.
func (s *DmpSystemInfo) Product() string {
	switch s.ProductType {
	case 1:
		return "Workstation"
	case 2:
		return "DomainController"
	case 3:
		return "Server"
	}
	return "Unknown"
}

// SystemTimeUTC is when the dump was taken (ISO 8601 UTC); ok=false if the
// dump does not record it.
func (s *DmpSystemInfo) SystemTimeUTC() (string, bool) {
	if s.SystemTime == 0 {
		return "", false
	}
	return base.FiletimeToISO(uint64(s.SystemTime))
}

// SystemUpTimeSecs is the system uptime in seconds; ok=false if the dump
// does not record it.
func (s *DmpSystemInfo) SystemUpTimeSecs() (uint64, bool) {
	if s.SystemUpTime <= 0 {
		return 0, false
	}
	return uint64(s.SystemUpTime / 10_000_000), true
}

// UnloadedDriver is a driver that the system unloaded recently, as the
// crash dump records it.
type UnloadedDriver struct {
	Name         string `json:"name"`
	StartAddress uint64 `json:"start_address"`
	EndAddress   uint64 `json:"end_address"`
}

// ClampProcessors clamps the untrusted header's processor count so a
// malformed dump can't drive an unbounded per-CPU register-buffer
// allocation.
func ClampProcessors(n uint32) uint32 {
	return min(max(n, 1), uint32(base.MaxProcessors))
}

// DmpInfo is what a crash dump's header (and, for a triage dump, its
// triage data) says.
type DmpInfo struct {
	DirectoryTableBase uint64
	BugCheckCode       uint32
	BugCheckParameters [4]uint64
	// Context is the header's CONTEXT record: the crashing processor's.
	Context RegisterFile
	// OffsetPrcbContext is KDDEBUGGER_DATA64.OffsetPrcbContext. A triage
	// dump's embedded copy gives it; for other dumps ntoseye reads it from
	// KDBG once virtual memory is available.
	OffsetPrcbContext *uint16
	// NumberProcessors is the header's processor count, clamped by
	// ClampProcessors.
	NumberProcessors   uint32
	IsTriage           bool
	PsLoadedModuleList uint64
	// DebuggerDataBlock is the header's KdDebuggerDataBlock, nil when zero.
	DebuggerDataBlock *uint64
	// TriageDrivers is a triage dump's loaded driver list.
	TriageDrivers   []TriageDriver
	Exception       *DmpException
	SystemInfo      *DmpSystemInfo
	UnloadedDrivers []UnloadedDriver
	// TaggedBlocks are the blocks bugcheck callbacks added to the dump (see
	// tagged.go).
	TaggedBlocks []TaggedBlock
	// TriageProcessSnapshot and TriageThreadSnapshot are a triage dump's
	// copies of the _EPROCESS and _ETHREAD; nil when absent.
	TriageProcessSnapshot []byte
	TriageThreadSnapshot  []byte
	TriagePrcbInfo        *TriagePrcbInfo
	BrokenDriver          *string
	TriageOverflowed      bool
	// TriageSignatureValid is whether the DGRT integrity signature at
	// ValidOffset was present and intact; false means the triage dump may
	// be truncated or corrupt.
	TriageSignatureValid bool
	KernBase             *uint64
	// TriageCallStack is the stack range a triage dump captured
	// (TRIAGE_DUMP64.TopOfStack and SizeOfCallStack); nil when it holds
	// none. Go addition: the stack pointer it starts at need not be the
	// header context's (a bugcheck with a trap frame captures the stack the
	// fault ran on).
	TriageCallStack *TriageCallStack
	// TriageDebuggerData is the copy of KDDEBUGGER_DATA64 a triage dump
	// embeds (TRIAGE_DUMP64.DebuggerDataOffset/Size), header included;
	// nil when it has none. Go addition: ntoseye reads only a few fields
	// of it (KernBase, OffsetPrcbContext, the sizes and PRCB offsets).
	// The block at DebuggerDataBlock is in the kernel image's data, which
	// a triage dump does not capture, so this copy is the only one.
	TriageDebuggerData []byte
}

// Arch is the dumped machine's architecture, from its header's machine
// type.
func (i *DmpInfo) Arch() (arch.Arch, bool) {
	if i.SystemInfo == nil || i.SystemInfo.MachineImageType > 0xffff {
		return 0, false
	}
	return arch.FromMachineType(uint16(i.SystemInfo.MachineImageType))
}

// DmpMem is an open kernel crash dump: its header information and its
// memory.
type DmpMem struct {
	file *base.MappedFile
	data []byte
	// Full/BMP/kernel dump: sorted by page-aligned GPA.
	pages PhysmemMap
	// Triage dump: sorted by VA, variable-size regions. Non-nil exactly
	// for a triage dump.
	blocks []TriageBlock
	info   DmpInfo
	kernel *AddressSpace
}

// Open maps the dump at path and parses it. Close releases the mapping.
func Open(path string) (*DmpMem, error) {
	file, err := base.MapFile(path)
	if err != nil {
		return nil, err
	}
	mem, err := openData(file.Data)
	if err != nil {
		file.Close()
		return nil, err
	}
	mem.file = file
	return mem, nil
}

// OpenBytes parses a dump held in memory. data must not change while the
// DmpMem is in use.
func OpenBytes(data []byte) (*DmpMem, error) {
	return openData(data)
}

func openData(data []byte) (*DmpMem, error) {
	if IsTriageDump(data) {
		return openTriage(data)
	}
	parsed, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return openFull(data, parsed)
}

func openFull(data []byte, parsed *ParsedDump) (*DmpMem, error) {
	hdr := &parsed.Headers
	a, err := DumpArch(hdr.MachineImageType)
	if err != nil {
		return nil, err
	}
	// The map is sorted ascending by GPA, which lookup relies on for its
	// binary search.
	pages := parsed.Physmem
	// Page contents are packed in file order, so the tagged blocks start
	// right after the page with the highest file offset.
	var taggedBlocks []TaggedBlock
	if len(pages) > 0 {
		last := slices.MaxFunc(pages, func(x, y PhysPage) int {
			return cmp.Compare(x.FileOffset, y.FileOffset)
		}).FileOffset
		taggedBlocks = TaggedBlocksAt(data, last+base.PageSize)
	}

	context := RegisterFileFromContext(a, hdr.ContextRecordBuffer[:])

	exc := &hdr.Exception
	nParams := min(int(exc.NumberParameters), 15)
	var exception *DmpException
	if exc.ExceptionCode != 0 || exc.ExceptionAddress != 0 {
		exception = &DmpException{
			Code:       exc.ExceptionCode,
			Flags:      exc.ExceptionFlags,
			Address:    exc.ExceptionAddress,
			Parameters: slices.Clone(exc.ExceptionInformation[:nParams]),
		}
	}

	systemInfo := &DmpSystemInfo{
		MajorVersion:     hdr.MajorVersion,
		MinorVersion:     hdr.MinorVersion,
		SystemTime:       hdr.SystemTime,
		SystemUpTime:     hdr.SystemUpTime,
		ProductType:      hdr.ProductType,
		SuiteMask:        hdr.SuiteMask,
		MachineImageType: hdr.MachineImageType,
		ServicePackBuild: 0,
	}

	var debuggerDataBlock *uint64
	if hdr.KdDebuggerDataBlock != 0 {
		block := hdr.KdDebuggerDataBlock
		debuggerDataBlock = &block
	}

	info := DmpInfo{
		DirectoryTableBase: hdr.DirectoryTableBase,
		BugCheckCode:       hdr.BugCheckCode,
		BugCheckParameters: hdr.BugCheckCodeParameters,
		// Read from KDBG by the session once guest virtual-memory
		// translation is available.
		OffsetPrcbContext:    nil,
		NumberProcessors:     ClampProcessors(hdr.NumberProcessors),
		IsTriage:             false,
		PsLoadedModuleList:   hdr.PsLoadedModuleList,
		DebuggerDataBlock:    debuggerDataBlock,
		Exception:            exception,
		SystemInfo:           systemInfo,
		TaggedBlocks:         taggedBlocks,
		TriageSignatureValid: true,
		Context:              context,
	}
	return newDmpMem(data, pages, nil, info), nil
}

func openTriage(data []byte) (*DmpMem, error) {
	info, blocks, err := ParseTriage(data)
	if err != nil {
		return nil, err
	}
	info.TriageDrivers = ParseDrivers(data)
	if blocks == nil {
		blocks = []TriageBlock{}
	}
	return newDmpMem(data, nil, blocks, *info), nil
}

func newDmpMem(data []byte, pages PhysmemMap, blocks []TriageBlock, info DmpInfo) *DmpMem {
	m := &DmpMem{data: data, pages: pages, blocks: blocks, info: info}
	dtb := info.DirectoryTableBase
	if blocks != nil {
		// A triage dump has no page tables: its memory is keyed by
		// virtual address.
		dtb = DTBIdentity
	}
	m.kernel = NewAddressSpace(m, info.Context.Arch(), dtb, dtb)
	return m
}

// Close releases the file mapping of a dump Open opened. The DmpMem, and
// slices it returned, must not be used afterwards.
func (m *DmpMem) Close() error {
	if m.file == nil {
		return nil
	}
	err := m.file.Close()
	m.file = nil
	m.data = nil
	return err
}

// Info is what the dump's header says.
func (m *DmpMem) Info() *DmpInfo { return &m.info }

// Arch is the dumped machine's architecture.
func (m *DmpMem) Arch() arch.Arch { return m.info.Context.Arch() }

// IsTriage reports whether the dump is a triage dump, whose memory is the
// regions it captured, keyed by virtual address.
func (m *DmpMem) IsTriage() bool { return m.blocks != nil }

// PhysicalPages is a full/bitmap/kernel dump's physical-memory map (nil
// for a triage dump).
func (m *DmpMem) PhysicalPages() PhysmemMap { return m.pages }

// TriageBlocks is a triage dump's captured memory regions, sorted by
// address (nil for other dumps).
func (m *DmpMem) TriageBlocks() []TriageBlock { return m.blocks }

// KernelAddressSpace is the kernel's virtual memory: the page tables at the
// header's DirectoryTableBase, or for a triage dump the memory it captured.
func (m *DmpMem) KernelAddressSpace() *AddressSpace { return m.kernel }

// AddressSpace is the virtual memory the page tables at dtb map, with
// kernel addresses walking kernelDtb where the architecture gives them a
// root of their own (ARM64's TTBR1).
func (m *DmpMem) AddressSpace(dtb, kernelDtb uint64) *AddressSpace {
	if m.IsTriage() {
		return m.kernel
	}
	return NewAddressSpace(m, m.Arch(), dtb, kernelDtb)
}

// ReadVirtual reads kernel virtual memory (see KernelAddressSpace).
func (m *DmpMem) ReadVirtual(address base.VirtAddr, buf []byte) error {
	return m.kernel.ReadVirtual(address, buf)
}

// lookup resolves an address to the exact file position and the number of
// contiguous bytes available from there.
func (m *DmpMem) lookup(addr uint64) (uint64, int, bool) {
	if m.blocks == nil {
		pageGPA := addr &^ (base.PageSize - 1)
		pageOffset := int(addr & (base.PageSize - 1))
		idx, found := slices.BinarySearchFunc(m.pages, pageGPA, func(p PhysPage, gpa uint64) int {
			return cmp.Compare(p.GPA, gpa)
		})
		if !found {
			return 0, 0, false
		}
		return m.pages[idx].FileOffset + uint64(pageOffset), pageSize - pageOffset, true
	}
	idx := sort.Search(len(m.blocks), func(i int) bool { return m.blocks[i].Address > addr })
	// Scan backwards: the nearest-start block may not contain addr when a
	// smaller overlapping block shadows a larger one.
	for i := idx - 1; i >= 0; i-- {
		block := &m.blocks[i]
		offsetInBlock := addr - block.Address
		if offsetInBlock < uint64(block.Size) {
			return block.Offset + offsetInBlock, int(uint64(block.Size) - offsetInBlock), true
		}
	}
	return 0, 0, false
}

func (m *DmpMem) badAddressError(addr uint64) error {
	if m.blocks != nil {
		return base.AddressNotInDump(addr)
	}
	return base.BadPhysicalAddress(addr)
}

// ReadPhysical reads the dump's physical memory at addr. For a triage dump,
// which has no physical memory, addr is a virtual address of the memory it
// captured, as ntoseye serves it (a triage dump's address space is the
// identity). A read that cannot complete fails with BadPhysicalAddress (a
// triage dump: AddressNotInDump) and leaves the bytes before the fault in
// buf.
func (m *DmpMem) ReadPhysical(addr base.PhysAddr, buf []byte) error {
	offset := 0
	for offset < len(buf) {
		curAddr := uint64(addr) + uint64(offset)
		if curAddr < uint64(addr) {
			return m.badAddressError(uint64(addr))
		}
		fileOffset, available, ok := m.lookup(curAddr)
		if !ok {
			return m.badAddressError(curAddr)
		}
		chunk := min(available, len(buf)-offset)

		if fileOffset > uint64(len(m.data)) || uint64(chunk) > uint64(len(m.data))-fileOffset {
			return m.badAddressError(curAddr)
		}
		copy(buf[offset:offset+chunk], m.data[fileOffset:fileOffset+uint64(chunk)])
		offset += chunk
	}
	return nil
}

// DumpTypeTriage is DUMP_HEADER64.DumpType of a triage (mini) dump, which
// DumpTypeFromU32 does not name because triage.go parses it instead.
const DumpTypeTriage DumpType = 0x4

// HeaderDumpType is DUMP_HEADER64.DumpType as the file records it:
// DumpTypeTriage for a triage dump, else one DumpTypeFromU32 names. Not part
// of ntoseye's DmpMem, which keeps the type only while parsing; the
// collector reports it.
func (m *DmpMem) HeaderDumpType() DumpType {
	value, _ := base.GetU32(m.data, offDumpType)
	return DumpType(value)
}

// TriageCallStack is the call stack a triage dump captured: Size bytes from
// TopOfStack up.
type TriageCallStack struct {
	TopOfStack uint64 `json:"top_of_stack"`
	Size       uint32 `json:"size"`
}

package userdump

// Writes a user-mode minidump (MDMP) of one process (.dump /u): the streams
// Parse reads, in the layouts WinDbg reads too. The memory goes in a
// Memory64ListStream whose data comes last, after every other stream, so
// their 32-bit RVAs stay small however large the process is; its ranges are
// decided before any byte of it is written.
//
// Ported from ntoseye's src/nt/userdump/write.rs.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"unicode/utf16"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
)

// MINIDUMP_TYPE: all of the process's memory, its handles, its unloaded
// modules, every region's state, and each thread's times and start
// address.
const (
	MiniDumpWithFullMemory      uint64 = 0x2
	MiniDumpWithHandleData      uint64 = 0x4
	MiniDumpWithUnloadedModules uint64 = 0x20
	MiniDumpWithFullMemoryInfo  uint64 = 0x800
	MiniDumpWithThreadInfo      uint64 = 0x1000
	minidumpHeaderSize                 = 32
	minidumpDirectoryEntrySize         = 12
	// baseStreams are the streams every minidump written here has: system
	// and misc info, threads and their info, modules, regions, and memory.
	baseStreams = 7
	// MINIDUMP_THREAD_INFO_LIST and MINIDUMP_MEMORY_INFO_LIST headers and
	// entries.
	threadInfoHeaderSize uint32 = 12
	threadInfoEntrySize  uint32 = 64
	memoryInfoHeaderSize uint32 = 16
	memoryInfoEntrySize  uint32 = 48
	// miscInfoSize is MINIDUMP_MISC_INFO_4: process ID and times, the time
	// zone, and the build string.
	miscInfoSize = 832
	// MINIDUMP_HANDLE_DATA_STREAM and MINIDUMP_HANDLE_DESCRIPTOR.
	handleHeaderSize     uint32 = 16
	handleDescriptorSize uint32 = 32
	// MINIDUMP_UNLOADED_MODULE_LIST and MINIDUMP_UNLOADED_MODULE.
	unloadedHeaderSize uint32 = 12
	unloadedEntrySize  uint32 = 24
)

// MinidumpWrite is a user-mode minidump that .dump /u wrote.
type MinidumpWrite struct {
	Path    string `json:"path"`
	Process string `json:"process"`
	Pid     uint64 `json:"pid"`
	Threads int    `json:"threads"`
	// ThreadsWithoutContext are the threads whose user-mode registers their
	// stacks did not give.
	ThreadsWithoutContext int `json:"threads_without_context"`
	Modules               int `json:"modules"`
	Regions               int `json:"regions"`
	// CapturedBytes are the bytes of memory the minidump holds.
	CapturedBytes uint64 `json:"captured_bytes"`
	// DemandZeroBytes are, of those, the bytes of committed pages never
	// touched, which are zeros.
	DemandZeroBytes uint64 `json:"demand_zero_bytes"`
	// UnreadablePages are the pages that translated but could not be read,
	// written as zeros.
	UnreadablePages uint64 `json:"unreadable_pages"`
}

// MinidumpSystem is the system the process ran on (SystemInfoStream).
type MinidumpSystem struct {
	Arch       arch.Arch
	Major      uint32
	Minor      uint32
	Build      uint32
	Processors uint8
	// ProcessorLevel is, on AMD64, the processor family; 0 when unknown.
	ProcessorLevel uint16
	// ProcessorRevision is, on AMD64, the model (high byte) and stepping
	// (low byte); 0 when unknown.
	ProcessorRevision uint16
	// ProductType is VER_NT_WORKSTATION (1), VER_NT_DOMAIN_CONTROLLER (2)
	// or VER_NT_SERVER (3).
	ProductType uint8
}

// AddressRange is the addresses Start..End, End exclusive (Rust's
// Range<u64>).
type AddressRange struct {
	Start uint64
	End   uint64
}

// MinidumpThread is a thread of the process.
type MinidumpThread struct {
	Tid           uint32
	Teb           uint64
	Priority      uint32
	PriorityClass uint32
	SuspendCount  uint32
	// Context is its user-mode CONTEXT, nil when it cannot be recovered.
	Context []byte
	// Stack is the used part of its user stack, from its stack pointer to
	// its base.
	Stack *AddressRange
	// FILETIMEs, and 100 ns counts for the CPU times; 0 when unknown.
	CreateTime   uint64
	ExitTime     uint64
	KernelTime   uint64
	UserTime     uint64
	StartAddress uint64
	// Name is its description (SetThreadDescription).
	Name *string
}

// MinidumpModule is a module the process's loader lists hold.
type MinidumpModule struct {
	Base          uint64
	Size          uint32
	Checksum      uint32
	TimeDateStamp uint32
	Path          string
	// CodeView is the image's CodeView record, as its debug directory holds
	// it; nil when it has none.
	CodeView []byte
	// Version is its VS_FIXEDFILEINFO, from its version resource.
	Version *[13]uint32
}

// MinidumpException is the exception the process stopped at
// (MINIDUMP_EXCEPTION_STREAM).
type MinidumpException struct {
	// Tid is the thread that raised it; its context is the exception's.
	Tid     uint32
	Code    uint32
	Flags   uint32
	Record  uint64
	Address uint64
	// Parameters is ExceptionInformation, at most 15.
	Parameters []uint64
}

// MinidumpHandle is a handle of the process (MINIDUMP_HANDLE_DESCRIPTOR).
type MinidumpHandle struct {
	Handle        uint64
	TypeName      *string
	ObjectName    *string
	Attributes    uint32
	GrantedAccess uint32
	HandleCount   uint32
	PointerCount  uint32
}

// MinidumpUnloadedModule is a module the process unloaded
// (MINIDUMP_UNLOADED_MODULE).
type MinidumpUnloadedModule struct {
	Base          uint64
	Size          uint32
	Checksum      uint32
	TimeDateStamp uint32
	Name          string
}

// MinidumpRegion is a region of the address space (MINIDUMP_MEMORY_INFO).
type MinidumpRegion struct {
	Base              uint64
	AllocationBase    uint64
	AllocationProtect uint32
	Size              uint64
	State             uint32
	Protect           uint32
	Kind              uint32
}

// MinidumpProcessTimes are a process's creation time, in seconds since
// 1970, and its user and kernel CPU time, in seconds.
type MinidumpProcessTimes struct {
	Create uint32
	User   uint32
	Kernel uint32
}

// MinidumpProcess is what a minidump of one process holds.
type MinidumpProcess struct {
	System MinidumpSystem
	// TimeDateStamp is when the dump was taken, in seconds since 1970.
	TimeDateStamp uint32
	Pid           uint32
	// Times are the process's times, when known.
	Times   *MinidumpProcessTimes
	Threads []MinidumpThread
	Modules []MinidumpModule
	Regions []MinidumpRegion
	// Memory is the memory to capture: page-aligned, ascending, not
	// overlapping.
	Memory []AddressRange
	// Zero are the pages of Memory that were never touched (demand-zero):
	// written as zeros, not read. Ascending, not overlapping.
	Zero []AddressRange
	// Handles are the process's handles, nil when they could not be read
	// (non-nil and empty for a process that has none).
	Handles []MinidumpHandle
	// Unloaded are the modules it unloaded, most recent last.
	Unloaded []MinidumpUnloadedModule
	// BuildString is the system's build string
	// (26100.1.amd64fre.ge_release.240331-1435).
	BuildString *string
	// TimeZoneBias is UTC minus local time, in minutes, daylight saving
	// included.
	TimeZoneBias *int32
	// Exception is the exception the process stopped at, if it did.
	Exception *MinidumpException
}

// streamBuffer is the streams before the memory data, laid out in one
// buffer whose first byte is at file offset base.
type streamBuffer struct {
	base  int
	bytes []byte
}

func (s *streamBuffer) rva() uint32 { return uint32(s.base + len(s.bytes)) }

func (s *streamBuffer) align(to int) {
	for (s.base+len(s.bytes))%to != 0 {
		s.bytes = append(s.bytes, 0)
	}
}

func (s *streamBuffer) u16(value uint16) { s.bytes = binary.LittleEndian.AppendUint16(s.bytes, value) }
func (s *streamBuffer) u32(value uint32) { s.bytes = binary.LittleEndian.AppendUint32(s.bytes, value) }
func (s *streamBuffer) u64(value uint64) { s.bytes = binary.LittleEndian.AppendUint64(s.bytes, value) }

// string writes a MINIDUMP_STRING: its length in bytes, UTF-16LE, and a
// NUL.
func (s *streamBuffer) string(text string) uint32 {
	s.align(4)
	rva := s.rva()
	units := utf16.Encode([]rune(text))
	s.u32(uint32(len(units) * 2))
	for _, unit := range units {
		s.u16(unit)
	}
	s.u16(0)
	return rva
}

// blob writes bytes as a blob, returning its location descriptor (size,
// rva).
func (s *streamBuffer) blob(bytes []byte) location {
	s.align(16)
	rva := s.rva()
	s.bytes = append(s.bytes, bytes...)
	return location{dataSize: uint32(len(bytes)), rva: rva}
}

// patchU32 patches a u32 written earlier at file offset rva.
func (s *streamBuffer) patchU32(rva uint32, value uint32) {
	base.WriteU32(s.bytes, int(rva)-s.base, value)
}

// capturedOffset is the file offset of the captured copy of r, when the
// dump captures all of it in one of memory's ranges, whose data starts at
// dataBase.
func capturedOffset(memory []AddressRange, dataBase uint64, r AddressRange) (uint64, bool) {
	offset := dataBase
	for _, captured := range memory {
		if captured.Start <= r.Start && r.End <= captured.End {
			return offset + (r.Start - captured.Start), true
		}
		offset += captured.End - captured.Start
	}
	return 0, false
}

type directoryEntry struct {
	streamType, size, rva uint32
}

// WriteMinidump writes the minidump of process to path. readPage(address,
// page) fills one page of process.Memory; a page it cannot read is written
// as zeros and counted, which is the count returned. shouldCancel, polled
// before each page, stops the write; onPage is called after each page.
// Either may be nil. The file appears at path only once it is complete.
func WriteMinidump(
	path string,
	process *MinidumpProcess,
	readPage func(address uint64, page []byte) bool,
	shouldCancel func() bool,
	onPage func(),
) (uint64, error) {
	var architecture uint16
	switch process.System.Arch {
	case arch.Amd64:
		architecture = PROCESSOR_ARCHITECTURE_AMD64
	case arch.Arm64:
		architecture = PROCESSOR_ARCHITECTURE_ARM64
	default:
		return 0, base.InvalidArgument(fmt.Sprintf("unsupported architecture %v", process.System.Arch))
	}
	page := base.PageSize
	for _, r := range process.Memory {
		if r.Start%page != 0 || r.End%page != 0 {
			return 0, base.InvalidArgument(fmt.Sprintf("memory range %#x-%#x is not page-aligned", r.Start, r.End))
		}
	}

	namedThreads := 0
	for _, thread := range process.Threads {
		if thread.Name != nil {
			namedThreads++
		}
	}
	streamCount := baseStreams
	if process.Exception != nil {
		streamCount++
	}
	if process.Handles != nil {
		streamCount++
	}
	if len(process.Unloaded) != 0 {
		streamCount++
	}
	if namedThreads != 0 {
		streamCount++
	}
	directorySize := streamCount * minidumpDirectoryEntrySize
	streams := &streamBuffer{base: minidumpHeaderSize + directorySize}
	directory := make([]directoryEntry, 0, streamCount)

	// SystemInfoStream: MINIDUMP_SYSTEM_INFO and its (empty) CSD version.
	systemRva := streams.rva()
	streams.u16(architecture)
	streams.u16(process.System.ProcessorLevel)
	streams.u16(process.System.ProcessorRevision)
	streams.bytes = append(streams.bytes, process.System.Processors, process.System.ProductType)
	streams.u32(process.System.Major)
	streams.u32(process.System.Minor)
	streams.u32(process.System.Build)
	streams.u32(PLATFORM_WIN32_NT)
	csdAt := streams.rva()
	streams.u32(0)                                             // CSDVersionRva, patched below
	streams.u16(0)                                             // SuiteMask
	streams.u16(0)                                             // Reserved2
	streams.bytes = append(streams.bytes, make([]byte, 24)...) // CPU_INFORMATION
	directory = append(directory, directoryEntry{SYSTEM_INFO_STREAM, streams.rva() - systemRva, systemRva})
	csd := streams.string("")
	streams.patchU32(csdAt, csd)

	// MiscInfoStream: MINIDUMP_MISC_INFO_4.
	streams.align(4)
	miscRva := streams.rva()
	var create, user, kernel uint32
	if process.Times != nil {
		create, user, kernel = process.Times.Create, process.Times.User, process.Times.Kernel
	}
	misc := make([]byte, miscInfoSize)
	flags := MISC1_PROCESS_ID
	if process.Times != nil {
		flags |= MISC1_PROCESS_TIMES
	}
	if process.TimeZoneBias != nil {
		flags |= MISC3_TIMEZONE
		// An unknown zone ID applies TIME_ZONE_INFORMATION.Bias as it is.
		base.WriteU32(misc, MISC_INFO_TIME_ZONE_ID, TIME_ZONE_ID_UNKNOWN)
		base.WriteU32(misc, MISC_INFO_TIME_ZONE, uint32(*process.TimeZoneBias))
	}
	if process.BuildString != nil {
		flags |= MISC4_BUILDSTRING
		units := utf16.Encode([]rune(*process.BuildString))
		for index, unit := range units[:min(len(units), MISC_INFO_BUILD_STRING_UNITS-1)] {
			base.WriteU16(misc, MISC_INFO_BUILD_STRING+index*2, unit)
		}
	}
	for index, value := range []uint32{miscInfoSize, flags, process.Pid, create, user, kernel} {
		base.WriteU32(misc, index*4, value)
	}
	streams.bytes = append(streams.bytes, misc...)
	directory = append(directory, directoryEntry{MISC_INFO_STREAM, miscInfoSize, miscRva})

	// HandleDataStream: MINIDUMP_HANDLE_DATA_STREAM, after the type and
	// object names it points at.
	if process.Handles != nil {
		names := make([][2]uint32, len(process.Handles))
		for i, handle := range process.Handles {
			if handle.TypeName != nil {
				names[i][0] = streams.string(*handle.TypeName)
			}
			if handle.ObjectName != nil {
				names[i][1] = streams.string(*handle.ObjectName)
			}
		}
		streams.align(4)
		handlesRva := streams.rva()
		streams.u32(handleHeaderSize)
		streams.u32(handleDescriptorSize)
		streams.u32(uint32(len(process.Handles)))
		streams.u32(0)
		for i, handle := range process.Handles {
			streams.u64(handle.Handle)
			streams.u32(names[i][0])
			streams.u32(names[i][1])
			streams.u32(handle.Attributes)
			streams.u32(handle.GrantedAccess)
			streams.u32(handle.HandleCount)
			streams.u32(handle.PointerCount)
		}
		directory = append(directory, directoryEntry{HANDLE_DATA_STREAM, streams.rva() - handlesRva, handlesRva})
	}

	// UnloadedModuleListStream: MINIDUMP_UNLOADED_MODULE_LIST.
	if len(process.Unloaded) != 0 {
		names := make([]uint32, len(process.Unloaded))
		for i, module := range process.Unloaded {
			names[i] = streams.string(module.Name)
		}
		streams.align(4)
		unloadedRva := streams.rva()
		streams.u32(unloadedHeaderSize)
		streams.u32(unloadedEntrySize)
		streams.u32(uint32(len(process.Unloaded)))
		for i, module := range process.Unloaded {
			streams.u64(module.Base)
			streams.u32(module.Size)
			streams.u32(module.Checksum)
			streams.u32(module.TimeDateStamp)
			streams.u32(names[i])
		}
		directory = append(directory, directoryEntry{UNLOADED_MODULE_LIST_STREAM, streams.rva() - unloadedRva, unloadedRva})
	}

	// ThreadNameListStream: MINIDUMP_THREAD_NAME_LIST.
	if namedThreads != 0 {
		type threadName struct{ tid, rva uint32 }
		var names []threadName
		for _, thread := range process.Threads {
			if thread.Name != nil {
				names = append(names, threadName{thread.Tid, streams.string(*thread.Name)})
			}
		}
		streams.align(4)
		namesRva := streams.rva()
		streams.u32(uint32(len(names)))
		for _, name := range names {
			streams.u32(name.tid)
			streams.u64(uint64(name.rva))
		}
		directory = append(directory, directoryEntry{THREAD_NAME_LIST_STREAM, streams.rva() - namesRva, namesRva})
	}

	// The memory data starts where the streams end, which is not known
	// until they are laid out, and threads point into it; the stack
	// descriptors are patched once it is.
	contexts := make([]*location, len(process.Threads))
	for i, thread := range process.Threads {
		if thread.Context != nil {
			loc := streams.blob(thread.Context)
			contexts[i] = &loc
		}
	}

	// ThreadListStream: MINIDUMP_THREAD_LIST.
	streams.align(4)
	threadsRva := streams.rva()
	streams.u32(uint32(len(process.Threads)))
	type stackPatch struct {
		at    uint32
		stack *AddressRange
	}
	var stackPatches []stackPatch
	for i, thread := range process.Threads {
		streams.u32(thread.Tid)
		streams.u32(thread.SuspendCount)
		streams.u32(thread.PriorityClass)
		streams.u32(thread.Priority)
		streams.u64(thread.Teb)
		var stackStart uint64
		if thread.Stack != nil {
			stackStart = thread.Stack.Start
		}
		streams.u64(stackStart)
		stackPatches = append(stackPatches, stackPatch{streams.rva(), thread.Stack})
		streams.u32(0) // Stack.Memory.DataSize
		streams.u32(0) // Stack.Memory.Rva
		var context location
		if contexts[i] != nil {
			context = *contexts[i]
		}
		streams.u32(context.dataSize)
		streams.u32(context.rva)
	}
	directory = append(directory, directoryEntry{THREAD_LIST_STREAM, streams.rva() - threadsRva, threadsRva})

	// ExceptionStream: MINIDUMP_EXCEPTION_STREAM, its context the raising
	// thread's.
	if exception := process.Exception; exception != nil {
		var context location
		for i, thread := range process.Threads {
			if thread.Tid == exception.Tid {
				if contexts[i] != nil {
					context = *contexts[i]
				}
				break
			}
		}
		streams.align(4)
		exceptionRva := streams.rva()
		streams.u32(exception.Tid)
		streams.u32(0)
		streams.u32(exception.Code)
		streams.u32(exception.Flags)
		streams.u64(exception.Record)
		streams.u64(exception.Address)
		parameters := exception.Parameters[:min(len(exception.Parameters), 15)]
		streams.u32(uint32(len(parameters)))
		streams.u32(0)
		for index := range 15 {
			var value uint64
			if index < len(parameters) {
				value = parameters[index]
			}
			streams.u64(value)
		}
		streams.u32(context.dataSize)
		streams.u32(context.rva)
		directory = append(directory, directoryEntry{EXCEPTION_STREAM, streams.rva() - exceptionRva, exceptionRva})
	}

	// ThreadInfoListStream: MINIDUMP_THREAD_INFO_LIST.
	threadInfoRva := streams.rva()
	streams.u32(threadInfoHeaderSize)
	streams.u32(threadInfoEntrySize)
	streams.u32(uint32(len(process.Threads)))
	for _, thread := range process.Threads {
		streams.u32(thread.Tid)
		streams.u32(0) // DumpFlags
		streams.u32(0) // DumpError
		streams.u32(0) // ExitStatus
		streams.u64(thread.CreateTime)
		streams.u64(thread.ExitTime)
		streams.u64(thread.KernelTime)
		streams.u64(thread.UserTime)
		streams.u64(thread.StartAddress)
		streams.u64(0) // Affinity
	}
	directory = append(directory, directoryEntry{THREAD_INFO_LIST_STREAM, streams.rva() - threadInfoRva, threadInfoRva})

	// ModuleListStream: MINIDUMP_MODULE_LIST, then the names and CodeView
	// records the modules point at.
	moduleNames := make([]uint32, len(process.Modules))
	for i, module := range process.Modules {
		moduleNames[i] = streams.string(module.Path)
	}
	codeviews := make([]location, len(process.Modules))
	for i, module := range process.Modules {
		if module.CodeView != nil {
			codeviews[i] = streams.blob(module.CodeView)
		}
	}
	streams.align(4)
	modulesRva := streams.rva()
	streams.u32(uint32(len(process.Modules)))
	for i, module := range process.Modules {
		streams.u64(module.Base)
		streams.u32(module.Size)
		streams.u32(module.Checksum)
		streams.u32(module.TimeDateStamp)
		streams.u32(moduleNames[i])
		var version [13]uint32
		if module.Version != nil {
			version = *module.Version
		}
		for _, word := range version {
			streams.u32(word)
		}
		streams.u32(codeviews[i].dataSize)
		streams.u32(codeviews[i].rva)
		streams.u64(0) // MiscRecord
		streams.u64(0) // Reserved0
		streams.u64(0) // Reserved1
	}
	directory = append(directory, directoryEntry{MODULE_LIST_STREAM, streams.rva() - modulesRva, modulesRva})

	// MemoryInfoListStream: MINIDUMP_MEMORY_INFO_LIST.
	streams.align(8)
	regionsRva := streams.rva()
	streams.u32(memoryInfoHeaderSize)
	streams.u32(memoryInfoEntrySize)
	streams.u64(uint64(len(process.Regions)))
	for _, region := range process.Regions {
		streams.u64(region.Base)
		streams.u64(region.AllocationBase)
		streams.u32(region.AllocationProtect)
		streams.u32(0)
		streams.u64(region.Size)
		streams.u32(region.State)
		streams.u32(region.Protect)
		streams.u32(region.Kind)
		streams.u32(0)
	}
	directory = append(directory, directoryEntry{MEMORY_INFO_LIST_STREAM, streams.rva() - regionsRva, regionsRva})

	// Memory64ListStream: MINIDUMP_MEMORY64_LIST, whose data follows it.
	memoryRva := streams.rva()
	memorySize := 16 + 16*len(process.Memory)
	dataBase := uint64(streams.base + len(streams.bytes) + memorySize)
	streams.u64(uint64(len(process.Memory)))
	streams.u64(dataBase)
	for _, r := range process.Memory {
		streams.u64(r.Start)
		streams.u64(r.End - r.Start)
	}
	directory = append(directory, directoryEntry{MEMORY64_LIST_STREAM, uint32(memorySize), memoryRva})
	if dataBase > math.MaxUint32 {
		return 0, base.DebugInfo("the process's streams do not fit in the first 4 GiB of a minidump")
	}

	// A stack the dump captures whole points at its copy, when the copy is
	// within the 32-bit reach of a location descriptor.
	for _, patch := range stackPatches {
		if patch.stack == nil {
			continue
		}
		offset, ok := capturedOffset(process.Memory, dataBase, *patch.stack)
		if !ok {
			continue
		}
		size := patch.stack.End - patch.stack.Start
		if size > math.MaxUint32 || offset > math.MaxUint32 {
			continue
		}
		streams.patchU32(patch.at, uint32(size))
		streams.patchU32(patch.at+4, uint32(offset))
	}

	header := make([]byte, 0, minidumpHeaderSize+directorySize)
	header = binary.LittleEndian.AppendUint32(header, MINIDUMP_SIGNATURE)
	header = binary.LittleEndian.AppendUint32(header, uint32(MINIDUMP_VERSION))
	header = binary.LittleEndian.AppendUint32(header, uint32(streamCount))
	header = binary.LittleEndian.AppendUint32(header, minidumpHeaderSize)
	header = binary.LittleEndian.AppendUint32(header, 0) // CheckSum
	header = binary.LittleEndian.AppendUint32(header, process.TimeDateStamp)
	dumpType := MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo | MiniDumpWithThreadInfo
	if process.Handles != nil {
		dumpType |= MiniDumpWithHandleData
	}
	if len(process.Unloaded) != 0 {
		dumpType |= MiniDumpWithUnloadedModules
	}
	header = binary.LittleEndian.AppendUint64(header, dumpType)
	for _, entry := range directory {
		header = binary.LittleEndian.AppendUint32(header, entry.streamType)
		header = binary.LittleEndian.AppendUint32(header, entry.size)
		header = binary.LittleEndian.AppendUint32(header, entry.rva)
	}

	temporaryPath, file, err := createTemporaryFile(path)
	if err != nil {
		return 0, err
	}
	keep := false
	defer func() {
		if !keep {
			file.Close() // a second Close after the one below only errs
			os.Remove(temporaryPath)
		}
	}()
	writer := bufio.NewWriter(file)
	if _, err := writer.Write(header); err != nil {
		return 0, base.IoError(err)
	}
	if _, err := writer.Write(streams.bytes); err != nil {
		return 0, base.IoError(err)
	}
	buffer := make([]byte, base.PageSize)
	var unreadable uint64
	zero := process.Zero
	for _, r := range process.Memory {
		for address := r.Start; address < r.End; address += page {
			if shouldCancel != nil && shouldCancel() {
				return 0, base.DebugInfo("dump canceled")
			}
			for len(zero) > 0 && zero[0].End <= address {
				zero = zero[1:]
			}
			if len(zero) > 0 && zero[0].Start <= address {
				clear(buffer)
			} else if !readPage(address, buffer) {
				clear(buffer)
				unreadable++
			}
			if _, err := writer.Write(buffer); err != nil {
				return 0, base.IoError(err)
			}
			if onPage != nil {
				onPage()
			}
		}
	}
	if err := writer.Flush(); err != nil {
		return 0, base.IoError(err)
	}
	if err := file.Close(); err != nil {
		return 0, base.IoError(err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return 0, base.IoError(err)
	}
	keep = true
	return unreadable, nil
}

// createTemporaryFile is a new file, private to the user, beside
// destination, for a dump to be written to and then renamed into place.
// (ntoseye's nt::dump_writer::create_temporary_file names it
// .<name>.ntoseye.tmp-<pid>-<sequence>; here os.CreateTemp picks the
// suffix after .<name>.ntoseye.tmp-<pid>-.)
func createTemporaryFile(destination string) (string, *os.File, error) {
	name := filepath.Base(destination)
	if destination == "" || name == "." || name == ".." || name == string(filepath.Separator) {
		return "", nil, base.DebugInfo(fmt.Sprintf("dump destination has no file name: %s", destination))
	}
	file, err := os.CreateTemp(filepath.Dir(destination), fmt.Sprintf(".%s.ntoseye.tmp-%d-*", name, os.Getpid()))
	if err != nil {
		return "", nil, base.IoError(err)
	}
	return file.Name(), file, nil
}

package userdump

// Parses the streams of a Windows user-mode minidump (MDMP): the header and
// stream directory, and the thread, module, memory, exception, system and
// process information streams a debugger reads. Every count, size and RVA
// comes from the file and is checked against it; a damaged record is
// dropped with a note saying why, and only a file whose header, directory,
// or system information cannot be read is refused.
//
// Ported from ntoseye's src/nt/userdump/parse.rs. The packed raw records
// are read field by field at their offsets; each raw* size constant is the
// size of the Rust struct of that name.

import (
	"fmt"
	"math"
	"math/bits"
	"sort"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

// MINIDUMP_SIGNATURE is "MDMP" read as a little-endian u32.
const MINIDUMP_SIGNATURE uint32 = 0x504d_444d

// MINIDUMP_VERSION is the low word of MINIDUMP_HEADER.Version.
const MINIDUMP_VERSION uint16 = 0xa793

// MINIDUMP_STREAM_TYPE values the parser reads.
const (
	UNUSED_STREAM               uint32 = 0
	THREAD_LIST_STREAM          uint32 = 3
	MODULE_LIST_STREAM          uint32 = 4
	MEMORY_LIST_STREAM          uint32 = 5
	EXCEPTION_STREAM            uint32 = 6
	SYSTEM_INFO_STREAM          uint32 = 7
	MEMORY64_LIST_STREAM        uint32 = 9
	HANDLE_DATA_STREAM          uint32 = 12
	FUNCTION_TABLE_STREAM       uint32 = 13
	UNLOADED_MODULE_LIST_STREAM uint32 = 14
	MISC_INFO_STREAM            uint32 = 15
	MEMORY_INFO_LIST_STREAM     uint32 = 16
	THREAD_INFO_LIST_STREAM     uint32 = 17
	THREAD_NAME_LIST_STREAM     uint32 = 24
)

// PLATFORM_WIN32_NT is VER_PLATFORM_WIN32_NT, the only platform a Windows
// minidump names.
const PLATFORM_WIN32_NT uint32 = 2

const (
	PROCESSOR_ARCHITECTURE_AMD64 uint16 = 9
	PROCESSOR_ARCHITECTURE_ARM64 uint16 = 12
)

const (
	MISC1_PROCESS_ID    uint32 = 0x1
	MISC1_PROCESS_TIMES uint32 = 0x2
	MISC3_TIMEZONE      uint32 = 0x40
	MISC4_BUILDSTRING   uint32 = 0x100
)

// MISC_INFO_TIME_ZONE_ID and MISC_INFO_TIME_ZONE are the offsets of
// MINIDUMP_MISC_INFO_3.TimeZoneId and the TIME_ZONE_INFORMATION that
// follows it.
const (
	MISC_INFO_TIME_ZONE_ID         = 56
	MISC_INFO_TIME_ZONE            = 60
	timeZoneInformationSize        = 172
	TIME_ZONE_ID_UNKNOWN    uint32 = 0
	TIME_ZONE_ID_STANDARD   uint32 = 1
	TIME_ZONE_ID_DAYLIGHT   uint32 = 2
)

// MISC_INFO_BUILD_STRING is the offset of MINIDUMP_MISC_INFO_4.BuildString:
// MISC_INFO_BUILD_STRING_UNITS UTF-16 units after the 232 bytes of
// MINIDUMP_MISC_INFO_3.
const (
	MISC_INFO_BUILD_STRING       = 232
	MISC_INFO_BUILD_STRING_UNITS = 260
)

// More streams, records, or ranges than this is no dump a debugger wrote;
// the bounds keep a corrupt count from driving the parser for minutes.
const (
	maxStreams        uint32 = 0x1000
	maxThreads        uint32 = 0x10_0000
	maxModules        uint32 = 0x10_0000
	maxMemoryRanges   uint64 = 0x100_0000
	maxHandles        uint32 = 0x100_0000
	maxFunctionTables uint32 = 0x10_0000
	// maxStringBytes is the longest MINIDUMP_STRING read, in bytes: a module
	// path or thread name is far shorter.
	maxStringBytes uint32 = 0x1_0000
)

// RUNTIME_FUNCTION sizes, which ntoseye defines as RUNTIME_FUNCTION_SIZE in
// src/arch/amd64/unwind.rs (12) and src/arch/arm64/unwind.rs (8). They are
// kept here until the unwind packages are ported.
const (
	amd64RuntimeFunctionSize = 12
	arm64RuntimeFunctionSize = 8
)

// Sizes of the raw records (the Rust #[repr(C, packed)] structs of
// parse.rs, and the #[repr(C)] information classes).
const (
	rawHeaderSize                 = 32
	rawDirectorySize              = 12
	rawMemoryDescriptorSize       = 16
	rawMemoryDescriptor64Size     = 16
	rawThreadSize                 = 48
	rawModuleSize                 = 108
	rawUnloadedModuleSize         = 24
	rawExceptionSize              = 168
	rawSystemInfoSize             = 32
	rawMiscInfoSize               = 24
	rawSizedListHeaderSize        = 12
	rawThreadInfoSize             = 64
	rawThreadNameSize             = 12
	rawHandleDataHeaderSize       = 16
	rawHandleDescriptorSize       = 32
	rawHandleObjectRvasSize       = 8
	rawHandleObjectInfoSize       = 12
	rawThreadBasicInformationSize = 48
	rawProcessBasicInfoSize       = 48
	rawSectionBasicInfoSize       = 24
	rawMemoryInfoListHeaderSize   = 16
	rawMemoryInfoSize             = 48
	rawFunctionTableHeaderSize    = 24
	rawFunctionTableDescSize      = 32
)

// MINIDUMP_HANDLE_OBJECT_INFORMATION_TYPEs.
const (
	miniThreadInformation1    uint32 = 1
	miniMutantInformation1    uint32 = 2
	miniMutantInformation2    uint32 = 3
	miniProcessInformation1   uint32 = 4
	miniProcessInformation2   uint32 = 5
	miniEventInformation1     uint32 = 6
	miniSectionInformation1   uint32 = 7
	miniSemaphoreInformation1 uint32 = 8
	// maxHandleObjectInfos is the most links of one handle's
	// object-information chain read: Windows writes at most two.
	maxHandleObjectInfos = 8
)

// location is MINIDUMP_LOCATION_DESCRIPTOR.
type location struct {
	dataSize uint32
	rva      uint32
}

func locationAt(b []byte, offset int) location {
	return location{dataSize: base.ReadU32(b, offset), rva: base.ReadU32(b, offset+4)}
}

func invalid(message string) error { return base.InvalidDump(message) }

// readAt is the size bytes at offset of data, ok=false when they do not
// fit.
func readAt(data []byte, offset uint64, size int) ([]byte, bool) {
	if offset > uint64(len(data)) || uint64(size) > uint64(len(data))-offset {
		return nil, false
	}
	return data[offset : offset+uint64(size)], true
}

func u32At(data []byte, offset uint64) (uint32, bool) {
	b, ok := readAt(data, offset, 4)
	if !ok {
		return 0, false
	}
	return base.ReadU32(b, 0), true
}

func u64At(data []byte, offset uint64) (uint64, bool) {
	b, ok := readAt(data, offset, 8)
	if !ok {
		return 0, false
	}
	return base.ReadU64(b, 0), true
}

// located is the bytes a location descriptor names, ok=false when they
// leave the file.
func located(data []byte, rva, size uint64) ([]byte, bool) {
	if rva > uint64(len(data)) || size > uint64(len(data))-rva {
		return nil, false
	}
	return data[rva : rva+size], true
}

// readString is the MINIDUMP_STRING at rva: a byte length, then that many
// bytes of UTF-16LE.
func readString(data []byte, rva uint64) (string, error) {
	length, ok := u32At(data, rva)
	if !ok {
		return "", fmt.Errorf("string at %#x is outside the file", rva)
	}
	if length > maxStringBytes || length%2 != 0 {
		return "", fmt.Errorf("string at %#x has an invalid length %#x", rva, length)
	}
	bytes, ok := located(data, rva+4, uint64(length))
	if !ok {
		return "", fmt.Errorf("string at %#x (%d bytes) leaves the file", rva, length)
	}
	return base.Utf16leLossy(bytes), nil
}

// platformName is what a MINIDUMP_SYSTEM_INFO.PlatformId that is not
// Windows NT names, with Breakpad's extensions (MD_OS_*).
func platformName(platform uint32) string {
	switch platform {
	case 0:
		return "Win32s"
	case 1:
		return "Windows 9x"
	case 0x8000:
		return "Unix"
	case 0x8101:
		return "macOS"
	case 0x8102:
		return "iOS"
	case 0x8201:
		return "Linux"
	case 0x8202:
		return "Solaris"
	case 0x8203:
		return "Android"
	case 0x8204:
		return "PS3"
	case 0x8205:
		return "Native Client"
	case 0x8206:
		return "Fuchsia"
	}
	return "unknown"
}

// architectureName is what a PROCESSOR_ARCHITECTURE_* value that is neither
// AMD64 nor ARM64 names.
func architectureName(architecture uint16) string {
	switch architecture {
	case 0:
		return "x86"
	case 5:
		return "ARM"
	case 6:
		return "IA-64"
	case 10:
		return "x86 on Win64"
	case 13:
		return "ARM on Win64"
	case 14:
		return "x86 on ARM64"
	}
	return "unknown"
}

// directory is the stream directory: each stream type's first location. A
// later stream of a type already seen is ignored with a note.
type directory struct {
	streams map[uint32]location
}

func (d *directory) stream(data []byte, kind uint32, notes *[]string) ([]byte, bool) {
	loc, ok := d.streams[kind]
	if !ok {
		return nil, false
	}
	bytes, ok := located(data, uint64(loc.rva), uint64(loc.dataSize))
	if !ok {
		*notes = append(*notes, fmt.Sprintf("%s at %#x (%#x bytes) leaves the file; ignored",
			streamName(kind), loc.rva, loc.dataSize))
	}
	return bytes, ok
}

func streamName(kind uint32) string {
	switch kind {
	case THREAD_LIST_STREAM:
		return "ThreadListStream"
	case MODULE_LIST_STREAM:
		return "ModuleListStream"
	case MEMORY_LIST_STREAM:
		return "MemoryListStream"
	case EXCEPTION_STREAM:
		return "ExceptionStream"
	case SYSTEM_INFO_STREAM:
		return "SystemInfoStream"
	case MEMORY64_LIST_STREAM:
		return "Memory64ListStream"
	case HANDLE_DATA_STREAM:
		return "HandleDataStream"
	case FUNCTION_TABLE_STREAM:
		return "FunctionTableStream"
	case UNLOADED_MODULE_LIST_STREAM:
		return "UnloadedModuleListStream"
	case MISC_INFO_STREAM:
		return "MiscInfoStream"
	case MEMORY_INFO_LIST_STREAM:
		return "MemoryInfoListStream"
	case THREAD_INFO_LIST_STREAM:
		return "ThreadInfoListStream"
	case THREAD_NAME_LIST_STREAM:
		return "ThreadNamesStream"
	}
	return "stream"
}

// IsMinidump reports whether data starts with the minidump signature.
// Kernel dumps start with PAGE, so the two never collide.
func IsMinidump(data []byte) bool {
	signature, ok := u32At(data, 0)
	return ok && signature == MINIDUMP_SIGNATURE
}

// ParsedUserDump is a parsed minidump: what it records, and where in the
// file each captured range of process memory is.
type ParsedUserDump struct {
	Info UserDumpInfo
	// Memory is disjoint and sorted by start.
	Memory []MemoryRange
}

// Parse parses a Windows user-mode minidump. It fails for a file that is
// not one, a header or directory outside the file, a missing or unreadable
// SystemInfoStream, a non-Windows platform (Breakpad/Crashpad), or an
// architecture other than AMD64 and ARM64.
func Parse(data []byte) (*ParsedUserDump, error) {
	header, ok := readAt(data, 0, rawHeaderSize)
	if !ok {
		return nil, invalid("minidump header is truncated")
	}
	if base.ReadU32(header, 0) != MINIDUMP_SIGNATURE {
		return nil, invalid("not a minidump (no MDMP signature)")
	}
	version := base.ReadU32(header, 4)
	if uint16(version) != MINIDUMP_VERSION {
		return nil, invalid(fmt.Sprintf("unknown minidump version 0x%04x", uint16(version)))
	}
	count := base.ReadU32(header, 8)
	if count > maxStreams {
		return nil, invalid(fmt.Sprintf("minidump claims %d streams", count))
	}
	directoryRva := uint64(base.ReadU32(header, 12))
	notes := []string{}
	streams := map[uint32]location{}
	for index := uint64(0); index < uint64(count); index++ {
		entry, ok := readAt(data, directoryRva+index*rawDirectorySize, rawDirectorySize)
		if !ok {
			return nil, invalid(fmt.Sprintf("stream directory at %#x (%d entries) leaves the file", directoryRva, count))
		}
		kind := base.ReadU32(entry, 0)
		if kind == UNUSED_STREAM {
			continue
		}
		if _, seen := streams[kind]; seen {
			notes = append(notes, fmt.Sprintf("%s (type %d) appears more than once; the first is used", streamName(kind), kind))
			continue
		}
		streams[kind] = locationAt(entry, 4)
	}
	dir := &directory{streams: streams}

	system, a, err := parseSystemInfo(data, dir)
	if err != nil {
		return nil, err
	}
	info := UserDumpInfo{
		TimeDateStamp:   base.ReadU32(header, 20),
		Flags:           base.ReadU64(header, 24),
		Arch:            a,
		System:          system,
		Threads:         []UserThreadInfo{},
		Modules:         []UserModule{},
		UnloadedModules: []UnloadedModule{},
		FunctionTables:  []FunctionTable{},
	}
	memory := &memoryMap{}

	if bytes, ok := dir.stream(data, MEMORY64_LIST_STREAM, &notes); ok {
		parseMemory64List(data, bytes, memory, &notes)
	}
	if bytes, ok := dir.stream(data, MEMORY_LIST_STREAM, &notes); ok {
		parseMemoryList(data, bytes, memory, &notes)
	}
	if bytes, ok := dir.stream(data, THREAD_LIST_STREAM, &notes); ok {
		info.Threads = parseThreadList(data, bytes, a, memory, &notes)
	}
	if bytes, ok := dir.stream(data, THREAD_INFO_LIST_STREAM, &notes); ok {
		mergeThreadInfo(bytes, info.Threads, &notes)
	}
	if bytes, ok := dir.stream(data, THREAD_NAME_LIST_STREAM, &notes); ok {
		mergeThreadNames(data, bytes, info.Threads, &notes)
	}
	if bytes, ok := dir.stream(data, MODULE_LIST_STREAM, &notes); ok {
		info.Modules = parseModuleList(data, bytes, &notes)
	}
	if bytes, ok := dir.stream(data, UNLOADED_MODULE_LIST_STREAM, &notes); ok {
		info.UnloadedModules = parseUnloadedModules(data, bytes, &notes)
	}
	if bytes, ok := dir.stream(data, EXCEPTION_STREAM, &notes); ok {
		info.Exception = parseException(data, bytes, a, &notes)
	}
	if bytes, ok := dir.stream(data, MISC_INFO_STREAM, &notes); ok {
		parseMiscInfo(bytes, &info, &notes)
	}
	if bytes, ok := dir.stream(data, HANDLE_DATA_STREAM, &notes); ok {
		info.Handles = parseHandleData(data, bytes, &notes)
	}
	if bytes, ok := dir.stream(data, MEMORY_INFO_LIST_STREAM, &notes); ok {
		info.Regions = parseMemoryInfoList(bytes, &notes)
	}
	if bytes, ok := dir.stream(data, FUNCTION_TABLE_STREAM, &notes); ok {
		info.FunctionTables = parseFunctionTables(data, bytes, a, memory, &notes)
	}

	info.Notes = notes
	return &ParsedUserDump{Info: info, Memory: memory.ranges()}, nil
}

func parseSystemInfo(data []byte, dir *directory) (UserSystemInfo, arch.Arch, error) {
	loc, ok := dir.streams[SYSTEM_INFO_STREAM]
	if !ok {
		return UserSystemInfo{}, 0, invalid("minidump has no SystemInfoStream, so its platform and architecture are unknown")
	}
	stream, ok := located(data, uint64(loc.rva), uint64(loc.dataSize))
	var raw []byte
	if ok {
		raw, ok = readAt(stream, 0, rawSystemInfoSize)
	}
	if !ok {
		return UserSystemInfo{}, 0, invalid("SystemInfoStream is truncated or leaves the file")
	}
	platform := base.ReadU32(raw, 20)
	if platform != PLATFORM_WIN32_NT {
		return UserSystemInfo{}, 0, base.UnsupportedDump(fmt.Sprintf(
			"this is a %s minidump (platform %#x), as Breakpad and Crashpad write; "+
				"ntoseye opens Windows minidumps", platformName(platform), platform))
	}
	architecture := base.ReadU16(raw, 0)
	var a arch.Arch
	switch architecture {
	case PROCESSOR_ARCHITECTURE_AMD64:
		a = arch.Amd64
	case PROCESSOR_ARCHITECTURE_ARM64:
		a = arch.Arm64
	default:
		return UserSystemInfo{}, 0, base.UnsupportedArch(fmt.Sprintf(
			"%s user-mode minidump (processor architecture %d)", architectureName(architecture), architecture))
	}
	var servicePack *string
	if rva := base.ReadU32(raw, 24); rva != 0 {
		if text, err := readString(data, uint64(rva)); err == nil && text != "" {
			servicePack = &text
		}
	}
	return UserSystemInfo{
		ProcessorLevel:     base.ReadU16(raw, 2),
		ProcessorRevision:  base.ReadU16(raw, 4),
		NumberOfProcessors: raw[6],
		ProductType:        raw[7],
		MajorVersion:       base.ReadU32(raw, 8),
		MinorVersion:       base.ReadU32(raw, 12),
		BuildNumber:        base.ReadU32(raw, 16),
		ServicePack:        servicePack,
	}, a, nil
}

// addRange records a captured range from its descriptor, clipped to the
// file. It returns whether any of it was recorded.
func addRange(memory *memoryMap, data []byte, start, size, offset uint64, what string, notes *[]string) bool {
	if size == 0 {
		return false
	}
	last, carry := bits.Add64(start, size-1, 0)
	if carry != 0 {
		*notes = append(*notes, fmt.Sprintf("%s at %#x (%#x bytes) wraps the address space; ignored", what, start, size))
		return false
	}
	var available uint64
	if uint64(len(data)) > offset {
		available = uint64(len(data)) - offset
	}
	available = min(available, size)
	if available == 0 {
		*notes = append(*notes, fmt.Sprintf("%s %#x-%#x is stored at %#x, outside the file; ignored", what, start, last, offset))
		return false
	}
	if available < size {
		*notes = append(*notes, fmt.Sprintf("%s %#x-%#x is cut short by the end of the file; %#x of %#x bytes are readable",
			what, start, last, available, size))
	}
	// A range that ends at the very top of the address space has no
	// exclusive end; its last byte is left out rather than overflowing.
	available = min(available, math.MaxUint64-start)
	memory.add(start, available, offset)
	return true
}

func parseMemory64List(data, stream []byte, memory *memoryMap, notes *[]string) {
	count, ok1 := u64At(stream, 0)
	baseRva, ok2 := u64At(stream, 8)
	if !ok1 || !ok2 {
		*notes = append(*notes, "Memory64ListStream header is truncated; its memory is not read")
		return
	}
	if count > maxMemoryRanges {
		*notes = append(*notes, fmt.Sprintf("Memory64ListStream claims %d ranges; its memory is not read", count))
		return
	}
	offset := baseRva
	for index := uint64(0); index < count; index++ {
		descriptor, ok := readAt(stream, 16+index*rawMemoryDescriptor64Size, rawMemoryDescriptor64Size)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("Memory64ListStream holds %d of its %d descriptors; the rest are not read", index, count))
			return
		}
		size := base.ReadU64(descriptor, 8)
		addRange(memory, data, base.ReadU64(descriptor, 0), size, offset, "memory range", notes)
		next, carry := bits.Add64(offset, size, 0)
		if carry != 0 {
			*notes = append(*notes, "Memory64ListStream data overflows the file offset; the rest is not read")
			return
		}
		offset = next
	}
}

func parseMemoryList(data, stream []byte, memory *memoryMap, notes *[]string) {
	count, ok := u32At(stream, 0)
	if !ok {
		*notes = append(*notes, "MemoryListStream header is truncated; its memory is not read")
		return
	}
	for index := uint64(0); index < uint64(count); index++ {
		descriptor, ok := readAt(stream, 4+index*rawMemoryDescriptorSize, rawMemoryDescriptorSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("MemoryListStream holds %d of its %d descriptors; the rest are not read", index, count))
			return
		}
		loc := locationAt(descriptor, 8)
		addRange(memory, data, base.ReadU64(descriptor, 0), uint64(loc.dataSize), uint64(loc.rva), "memory range", notes)
	}
}

// readContext is the raw CONTEXT a location names, checked for the dump's
// architecture: the full structure, the architecture flag, and the control
// and integer registers a context needs to place a thread. On failure it
// returns why.
func readContext(data []byte, loc location, a arch.Arch) ([]byte, *string) {
	fail := func(format string, args ...any) ([]byte, *string) {
		reason := fmt.Sprintf(format, args...)
		return nil, &reason
	}
	size := a.ContextSize()
	contextFlags := a.ContextFlags()
	if loc.dataSize == 0 && loc.rva == 0 {
		return fail("the dump records no context")
	}
	if uint64(loc.dataSize) < uint64(size) {
		return fail("the context is %#x bytes, short of the %#x an %s CONTEXT takes", loc.dataSize, size, a.Label())
	}
	bytes, ok := located(data, uint64(loc.rva), uint64(size))
	if !ok {
		return fail("the context at %#x leaves the file", loc.rva)
	}
	flags, _ := u32At(bytes, uint64(contextFlags.Offset))
	if flags&contextFlags.Architecture == 0 {
		return fail("the context flags %#x do not mark an %s CONTEXT", flags, a.Label())
	}
	required := contextFlags.Control | contextFlags.Integer
	if flags&required != required {
		return fail("the context flags %#x lack the control or integer registers", flags)
	}
	return append([]byte(nil), bytes...), nil
}

func parseThreadList(data, stream []byte, a arch.Arch, memory *memoryMap, notes *[]string) []UserThreadInfo {
	count, ok := u32At(stream, 0)
	if !ok {
		*notes = append(*notes, "ThreadListStream header is truncated; no threads are listed")
		return []UserThreadInfo{}
	}
	if count > maxThreads {
		*notes = append(*notes, fmt.Sprintf("ThreadListStream claims %d threads; no threads are listed", count))
		return []UserThreadInfo{}
	}
	threads := make([]UserThreadInfo, 0, count)
	for index := uint64(0); index < uint64(count); index++ {
		raw, ok := readAt(stream, 4+index*rawThreadSize, rawThreadSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("ThreadListStream holds %d of its %d threads; the rest are not listed", index, count))
			break
		}
		tid := base.ReadU32(raw, 0)
		stackStart := base.ReadU64(raw, 24)
		stackLocation := locationAt(raw, 32)
		stackSize := uint64(stackLocation.dataSize)
		var stack *CapturedStack
		if addRange(memory, data, stackStart, stackSize, uint64(stackLocation.rva), fmt.Sprintf("thread %#x stack", tid), notes) {
			stack = &CapturedStack{Start: stackStart, Size: stackSize}
		}
		context, contextError := readContext(data, locationAt(raw, 40), a)
		threads = append(threads, UserThreadInfo{
			Tid:           tid,
			SuspendCount:  base.ReadU32(raw, 4),
			PriorityClass: base.ReadU32(raw, 8),
			Priority:      base.ReadU32(raw, 12),
			Teb:           base.ReadU64(raw, 16),
			Stack:         stack,
			Context:       context,
			ContextError:  contextError,
		})
	}
	return threads
}

func findThread(threads []UserThreadInfo, tid uint32) *UserThreadInfo {
	for i := range threads {
		if threads[i].Tid == tid {
			return &threads[i]
		}
	}
	return nil
}

func mergeThreadInfo(stream []byte, threads []UserThreadInfo, notes *[]string) {
	header, ok := readAt(stream, 0, rawSizedListHeaderSize)
	if !ok {
		*notes = append(*notes, "ThreadInfoListStream header is truncated; ignored")
		return
	}
	headerSize, entrySize := base.ReadU32(header, 0), base.ReadU32(header, 4)
	if headerSize < rawSizedListHeaderSize || entrySize < rawThreadInfoSize {
		*notes = append(*notes, fmt.Sprintf("ThreadInfoListStream has header size %#x and entry size %#x, too small for its records; ignored",
			headerSize, entrySize))
		return
	}
	count := base.ReadU32(header, 8)
	for index := uint64(0); index < uint64(count); index++ {
		offset := uint64(headerSize) + index*uint64(entrySize)
		raw, ok := readAt(stream, offset, rawThreadInfoSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("ThreadInfoListStream holds %d of its %d entries; the rest are ignored", index, count))
			return
		}
		if thread := findThread(threads, base.ReadU32(raw, 0)); thread != nil {
			thread.Times = &UserThreadTimes{
				ExitStatus:   base.ReadU32(raw, 12),
				CreateTime:   base.ReadU64(raw, 16),
				ExitTime:     base.ReadU64(raw, 24),
				KernelTime:   base.ReadU64(raw, 32),
				UserTime:     base.ReadU64(raw, 40),
				StartAddress: base.ReadU64(raw, 48),
				Affinity:     base.ReadU64(raw, 56),
			}
		}
	}
}

func mergeThreadNames(data, stream []byte, threads []UserThreadInfo, notes *[]string) {
	count, ok := u32At(stream, 0)
	if !ok {
		*notes = append(*notes, "ThreadNamesStream header is truncated; ignored")
		return
	}
	for index := uint64(0); index < uint64(count); index++ {
		raw, ok := readAt(stream, 4+index*rawThreadNameSize, rawThreadNameSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("ThreadNamesStream holds %d of its %d names; the rest are ignored", index, count))
			return
		}
		tid := base.ReadU32(raw, 0)
		thread := findThread(threads, tid)
		if thread == nil {
			continue
		}
		name, err := readString(data, base.ReadU64(raw, 4))
		switch {
		case err != nil:
			*notes = append(*notes, fmt.Sprintf("thread %#x name: %s", tid, err))
		case name != "":
			thread.Name = &name
		}
	}
}

// fileVersion is a VS_FIXEDFILEINFO's file and product version as a.b.c.d,
// nil when the record is absent (its signature is not 0xfeef04bd).
func fileVersion(info [13]uint32) *UserModuleVersion {
	if info[0] != 0xfeef_04bd {
		return nil
	}
	format := func(ms, ls uint32) string {
		return fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&0xffff, ls>>16, ls&0xffff)
	}
	return &UserModuleVersion{File: format(info[2], info[3]), Product: format(info[4], info[5])}
}

func parseModuleList(data, stream []byte, notes *[]string) []UserModule {
	count, ok := u32At(stream, 0)
	if !ok {
		*notes = append(*notes, "ModuleListStream header is truncated; no modules are listed")
		return []UserModule{}
	}
	if count > maxModules {
		*notes = append(*notes, fmt.Sprintf("ModuleListStream claims %d modules; no modules are listed", count))
		return []UserModule{}
	}
	modules := make([]UserModule, 0, count)
	for index := uint64(0); index < uint64(count); index++ {
		raw, ok := readAt(stream, 4+index*rawModuleSize, rawModuleSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("ModuleListStream holds %d of its %d modules; the rest are not listed", index, count))
			break
		}
		moduleBase := base.ReadU64(raw, 0)
		size := base.ReadU32(raw, 8)
		if _, carry := bits.Add64(moduleBase, uint64(size), 0); size == 0 || carry != 0 {
			*notes = append(*notes, fmt.Sprintf("module at %#x has an invalid size %#x; not listed", moduleBase, size))
			continue
		}
		path, err := readString(data, uint64(base.ReadU32(raw, 20)))
		if err != nil {
			*notes = append(*notes, fmt.Sprintf("module at %#x name: %s", moduleBase, err))
		}
		if path == "" {
			path = fmt.Sprintf("module_%x", moduleBase)
		}
		cv := locationAt(raw, 76)
		var codeview *pe.CodeView
		switch {
		case cv.rva == 0 || cv.dataSize == 0:
		case uint64(cv.dataSize) > pe.MaxCodeViewBytes:
			*notes = append(*notes, fmt.Sprintf("%s: CodeView record at %#x is %#x bytes, more than %#x; ignored",
				path, cv.rva, cv.dataSize, pe.MaxCodeViewBytes))
		default:
			if bytes, ok := located(data, uint64(cv.rva), uint64(cv.dataSize)); ok {
				if record, err := pe.DecodeCodeView(bytes); err == nil {
					codeview = &record
				} else {
					*notes = append(*notes, fmt.Sprintf("%s: %s", path, err))
				}
			} else {
				*notes = append(*notes, fmt.Sprintf("%s: CodeView record at %#x leaves the file; ignored", path, cv.rva))
			}
		}
		var versionInfo [13]uint32
		for i := range versionInfo {
			versionInfo[i] = base.ReadU32(raw, 24+i*4)
		}
		modules = append(modules, UserModule{
			Base:          moduleBase,
			Size:          size,
			Checksum:      base.ReadU32(raw, 12),
			TimeDateStamp: base.ReadU32(raw, 16),
			Path:          path,
			Version:       fileVersion(versionInfo),
			CodeView:      codeview,
		})
	}
	return modules
}

func parseUnloadedModules(data, stream []byte, notes *[]string) []UnloadedModule {
	header, ok := readAt(stream, 0, rawSizedListHeaderSize)
	if !ok {
		*notes = append(*notes, "UnloadedModuleListStream header is truncated; ignored")
		return []UnloadedModule{}
	}
	headerSize, entrySize := base.ReadU32(header, 0), base.ReadU32(header, 4)
	if headerSize < rawSizedListHeaderSize || entrySize < rawUnloadedModuleSize {
		*notes = append(*notes, fmt.Sprintf("UnloadedModuleListStream has header size %#x and entry size %#x, too small for its records; ignored",
			headerSize, entrySize))
		return []UnloadedModule{}
	}
	count := min(base.ReadU32(header, 8), maxModules)
	modules := []UnloadedModule{}
	for index := uint64(0); index < uint64(count); index++ {
		offset := uint64(headerSize) + index*uint64(entrySize)
		raw, ok := readAt(stream, offset, rawUnloadedModuleSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("UnloadedModuleListStream holds %d of its %d entries; the rest are ignored", index, count))
			break
		}
		moduleBase := base.ReadU64(raw, 0)
		name, err := readString(data, uint64(base.ReadU32(raw, 20)))
		if err != nil || name == "" {
			name = fmt.Sprintf("module_%x", moduleBase)
		}
		modules = append(modules, UnloadedModule{
			Base:          moduleBase,
			Size:          base.ReadU32(raw, 8),
			Checksum:      base.ReadU32(raw, 12),
			TimeDateStamp: base.ReadU32(raw, 16),
			Name:          name,
		})
	}
	return modules
}

func parseException(data, stream []byte, a arch.Arch, notes *[]string) *UserException {
	raw, ok := readAt(stream, 0, rawExceptionSize)
	if !ok {
		*notes = append(*notes, "ExceptionStream is truncated; the exception is not shown")
		return nil
	}
	count := min(uint64(base.ReadU32(raw, 32)), 15)
	parameters := make([]uint64, count)
	for i := range parameters {
		parameters[i] = base.ReadU64(raw, 40+i*8)
	}
	context, contextError := readContext(data, locationAt(raw, 160), a)
	return &UserException{
		ThreadID:     base.ReadU32(raw, 0),
		Code:         base.ReadU32(raw, 8),
		Flags:        base.ReadU32(raw, 12),
		Record:       base.ReadU64(raw, 16),
		Address:      base.ReadU64(raw, 24),
		Parameters:   parameters,
		Context:      context,
		ContextError: contextError,
	}
}

func parseMiscInfo(stream []byte, info *UserDumpInfo, notes *[]string) {
	raw, ok := readAt(stream, 0, rawMiscInfoSize)
	if !ok {
		*notes = append(*notes, "MiscInfoStream is truncated; ignored")
		return
	}
	size := min(uint64(base.ReadU32(raw, 0)), uint64(len(stream)))
	flags := base.ReadU32(raw, 4)
	if flags&MISC1_PROCESS_ID != 0 {
		pid := base.ReadU32(raw, 8)
		info.ProcessID = &pid
	}
	if flags&MISC1_PROCESS_TIMES != 0 {
		create := base.ReadU32(raw, 12)
		info.ProcessCreateTime = &create
		info.ProcessCPUTimes = &ProcessCPUTimes{User: base.ReadU32(raw, 16), Kernel: base.ReadU32(raw, 20)}
	}
	if flags&MISC3_TIMEZONE != 0 && size >= MISC_INFO_TIME_ZONE+timeZoneInformationSize {
		id, _ := u32At(stream, MISC_INFO_TIME_ZONE_ID)
		info.TimeZone = parseTimeZone(id, stream[MISC_INFO_TIME_ZONE:MISC_INFO_TIME_ZONE+timeZoneInformationSize])
	}
	buildEnd := uint64(MISC_INFO_BUILD_STRING + MISC_INFO_BUILD_STRING_UNITS*2)
	if flags&MISC4_BUILDSTRING != 0 && size >= buildEnd {
		build := base.Utf16leNulTerminated(stream[MISC_INFO_BUILD_STRING:buildEnd])
		if build != "" {
			info.BuildString = &build
		}
	}
}

// parseTimeZone is the zone a TIME_ZONE_INFORMATION describes in the period
// id names: Bias, plus StandardBias or DaylightBias. An unknown period
// (TIME_ZONE_ID_UNKNOWN, no daylight saving) takes the standard one.
func parseTimeZone(id uint32, zone []byte) *UserTimeZone {
	// Bias, StandardName[32], StandardDate, StandardBias, DaylightName[32],
	// DaylightDate, DaylightBias.
	if len(zone) < timeZoneInformationSize {
		return nil
	}
	bias := int32(base.ReadU32(zone, 0))
	var name string
	var extra int32
	switch id {
	case TIME_ZONE_ID_UNKNOWN, TIME_ZONE_ID_STANDARD:
		name = base.Utf16leNulTerminated(zone[4:68])
		extra = int32(base.ReadU32(zone, 84))
	case TIME_ZONE_ID_DAYLIGHT:
		name = base.Utf16leNulTerminated(zone[88:152])
		extra = int32(base.ReadU32(zone, 168))
	default:
		return nil
	}
	sum := int64(bias) + int64(extra)
	if sum < math.MinInt32 || sum > math.MaxInt32 {
		return nil
	}
	return &UserTimeZone{Bias: int32(sum), Name: name}
}

func parseHandleData(data, stream []byte, notes *[]string) []UserHandle {
	header, ok := readAt(stream, 0, rawHandleDataHeaderSize)
	if !ok {
		*notes = append(*notes, "HandleDataStream header is truncated; no handles are listed")
		return []UserHandle{}
	}
	headerSize, entrySize := base.ReadU32(header, 0), base.ReadU32(header, 4)
	if headerSize < rawHandleDataHeaderSize || entrySize < rawHandleDescriptorSize {
		*notes = append(*notes, fmt.Sprintf("HandleDataStream has header size %#x and descriptor size %#x, too small for its records; no handles are listed",
			headerSize, entrySize))
		return []UserHandle{}
	}
	count := min(base.ReadU32(header, 8), maxHandles)
	str := func(rva uint32, what string, handle uint64) *string {
		if rva == 0 {
			return nil
		}
		text, err := readString(data, uint64(rva))
		if err != nil {
			*notes = append(*notes, fmt.Sprintf("handle %#x %s: %s", handle, what, err))
			return nil
		}
		if text == "" {
			return nil
		}
		return &text
	}
	handles := make([]UserHandle, 0, count)
	for index := uint64(0); index < uint64(count); index++ {
		offset := uint64(headerSize) + index*uint64(entrySize)
		raw, ok := readAt(stream, offset, rawHandleDescriptorSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("HandleDataStream holds %d of its %d descriptors; the rest are not listed", index, count))
			break
		}
		handle := base.ReadU64(raw, 0)
		var objectInfo *HandleObjectInfo
		if entrySize >= rawHandleDescriptorSize+rawHandleObjectRvasSize {
			if rvas, ok := readAt(stream, offset+rawHandleDescriptorSize, rawHandleObjectRvasSize); ok {
				objectInfo = handleObjectInfo(data, base.ReadU32(rvas, 0), handle, notes)
			}
		}
		handles = append(handles, UserHandle{
			Handle:        handle,
			TypeName:      str(base.ReadU32(raw, 8), "type name", handle),
			ObjectName:    str(base.ReadU32(raw, 12), "object name", handle),
			Attributes:    base.ReadU32(raw, 16),
			GrantedAccess: base.ReadU32(raw, 20),
			HandleCount:   base.ReadU32(raw, 24),
			PointerCount:  base.ReadU32(raw, 28),
			ObjectInfo:    objectInfo,
		})
	}
	return handles
}

// handleObjectInfo is the object information of handle whose chain starts
// at rva, nil when it has none. A mutant's two links, its state and its
// owner, make one value; of other links, the first is kept.
func handleObjectInfo(data []byte, rva uint32, handle uint64, notes *[]string) *HandleObjectInfo {
	var info *HandleObjectInfo
	for range maxHandleObjectInfos {
		if rva == 0 {
			break
		}
		link, ok := readAt(data, uint64(rva), rawHandleObjectInfoSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("handle %#x object information at %#x is outside the file", handle, rva))
			break
		}
		kind, size := base.ReadU32(link, 4), base.ReadU32(link, 8)
		body := uint64(rva) + rawHandleObjectInfoSize
		bytes, ok := located(data, body, uint64(size))
		if !ok {
			*notes = append(*notes, fmt.Sprintf("handle %#x object information of kind %d leaves the file", handle, kind))
			break
		}
		var decoded *HandleObjectInfo
		switch kind {
		case miniThreadInformation1:
			if raw, ok := readAt(bytes, 0, rawThreadBasicInformationSize); ok {
				decoded = &HandleObjectInfo{Kind: HandleObjectThread, Thread: &HandleThreadInfo{
					ExitStatus:   base.ReadU32(raw, 0),
					Teb:          base.ReadU64(raw, 8),
					ProcessID:    base.ReadU64(raw, 16),
					ThreadID:     base.ReadU64(raw, 24),
					Affinity:     base.ReadU64(raw, 32),
					Priority:     int32(base.ReadU32(raw, 40)),
					BasePriority: int32(base.ReadU32(raw, 44)),
				}}
			}
		// The second form is PROCESS_EXTENDED_BASIC_INFORMATION: its size,
		// then the basic information.
		case miniProcessInformation1, miniProcessInformation2:
			at := uint64(0)
			if kind == miniProcessInformation2 {
				at = 8
			}
			if raw, ok := readAt(bytes, at, rawProcessBasicInfoSize); ok {
				decoded = &HandleObjectInfo{Kind: HandleObjectProcess, Process: &HandleProcessInfo{
					ExitStatus:      base.ReadU32(raw, 0),
					Peb:             base.ReadU64(raw, 8),
					Affinity:        base.ReadU64(raw, 16),
					BasePriority:    int32(base.ReadU32(raw, 24)),
					ProcessID:       base.ReadU64(raw, 32),
					ParentProcessID: base.ReadU64(raw, 40),
				}}
			}
		// EVENT_TYPE: 0 is NotificationEvent.
		case miniEventInformation1:
			if raw, ok := readAt(bytes, 0, 8); ok {
				decoded = &HandleObjectInfo{Kind: HandleObjectEvent, Event: &HandleEventInfo{
					ManualReset: base.ReadU32(raw, 0) == 0,
					Signaled:    base.ReadU32(raw, 4) != 0,
				}}
			}
		case miniMutantInformation1:
			if raw, ok := readAt(bytes, 0, 6); ok {
				mutant := &HandleMutantInfo{
					CurrentCount:  int32(base.ReadU32(raw, 0)),
					OwnedByCaller: raw[4] != 0,
					Abandoned:     raw[5] != 0,
				}
				if info != nil && info.Mutant != nil {
					mutant.OwnerProcessID = info.Mutant.OwnerProcessID
					mutant.OwnerThreadID = info.Mutant.OwnerThreadID
				}
				decoded = &HandleObjectInfo{Kind: HandleObjectMutant, Mutant: mutant}
			}
		case miniMutantInformation2:
			if raw, ok := readAt(bytes, 0, 16); ok {
				mutant := &HandleMutantInfo{}
				if info != nil && info.Mutant != nil {
					mutant = info.Mutant
				}
				info = nil
				process, thread := base.ReadU64(raw, 0), base.ReadU64(raw, 8)
				mutant.OwnerProcessID = &process
				mutant.OwnerThreadID = &thread
				decoded = &HandleObjectInfo{Kind: HandleObjectMutant, Mutant: mutant}
			}
		case miniSectionInformation1:
			if raw, ok := readAt(bytes, 0, rawSectionBasicInfoSize); ok {
				decoded = &HandleObjectInfo{Kind: HandleObjectSection, Section: &HandleSectionInfo{
					BaseAddress: base.ReadU64(raw, 0),
					Attributes:  base.ReadU32(raw, 8),
					MaximumSize: base.ReadU64(raw, 16),
				}}
			}
		case miniSemaphoreInformation1:
			if raw, ok := readAt(bytes, 0, 8); ok {
				decoded = &HandleObjectInfo{Kind: HandleObjectSemaphore, Semaphore: &HandleSemaphoreInfo{
					CurrentCount: int32(base.ReadU32(raw, 0)),
					MaximumCount: int32(base.ReadU32(raw, 4)),
				}}
			}
		default:
			decoded = &HandleObjectInfo{Kind: HandleObjectOther, Other: &HandleOtherInfo{Kind: kind, Size: size}}
		}
		switch {
		case decoded == nil:
			*notes = append(*notes, fmt.Sprintf("handle %#x object information of kind %d is %d bytes, too few for it", handle, kind, size))
		case decoded.Kind == HandleObjectMutant:
			info = decoded
		case info == nil:
			info = decoded
		}
		rva = base.ReadU32(link, 0)
	}
	return info
}

func parseMemoryInfoList(stream []byte, notes *[]string) []MemoryRegion {
	header, ok := readAt(stream, 0, rawMemoryInfoListHeaderSize)
	if !ok {
		*notes = append(*notes, "MemoryInfoListStream header is truncated; no regions are listed")
		return []MemoryRegion{}
	}
	headerSize, entrySize := base.ReadU32(header, 0), base.ReadU32(header, 4)
	if headerSize < rawMemoryInfoListHeaderSize || entrySize < rawMemoryInfoSize {
		*notes = append(*notes, fmt.Sprintf("MemoryInfoListStream has header size %#x and entry size %#x, too small for its records; no regions are listed",
			headerSize, entrySize))
		return []MemoryRegion{}
	}
	count := min(base.ReadU64(header, 8), maxMemoryRanges)
	regions := []MemoryRegion{}
	for index := uint64(0); index < count; index++ {
		offset := uint64(headerSize) + index*uint64(entrySize)
		raw, ok := readAt(stream, offset, rawMemoryInfoSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("MemoryInfoListStream holds %d of its %d regions; the rest are not listed", index, count))
			break
		}
		regionBase, size := base.ReadU64(raw, 0), base.ReadU64(raw, 24)
		if _, carry := bits.Add64(regionBase, size-1, 0); size == 0 || carry != 0 {
			*notes = append(*notes, fmt.Sprintf("memory region at %#x has an invalid size %#x; not listed", regionBase, size))
			continue
		}
		regions = append(regions, MemoryRegion{
			Base:              regionBase,
			AllocationBase:    base.ReadU64(raw, 8),
			AllocationProtect: base.ReadU32(raw, 16),
			Size:              size,
			State:             base.ReadU32(raw, 32),
			Protect:           base.ReadU32(raw, 36),
			Kind:              base.ReadU32(raw, 40),
		})
	}
	sort.SliceStable(regions, func(i, j int) bool { return regions[i].Base < regions[j].Base })
	before := len(regions)
	// The last byte kept so far, inclusive: a region may end at the top of
	// the address space, where its exclusive end does not fit in a u64.
	var last *uint64
	kept := regions[:0]
	for _, region := range regions {
		if last == nil || region.Base > *last {
			end := region.Base + (region.Size - 1)
			last = &end
			kept = append(kept, region)
		}
	}
	regions = kept
	if len(regions) < before {
		*notes = append(*notes, fmt.Sprintf("MemoryInfoListStream has %d regions overlapping earlier ones; they are not listed", before-len(regions)))
	}
	return regions
}

// parseFunctionTables reads the dynamic function tables of
// FunctionTableStream: the unwind entries for code outside every module,
// such as JIT-compiled code. An ARM64 entry records no end; its length is
// in its packed unwind data, or in its .xdata header in process memory,
// read from memory.
func parseFunctionTables(data, stream []byte, a arch.Arch, memory *memoryMap, notes *[]string) []FunctionTable {
	header, ok := readAt(stream, 0, rawFunctionTableHeaderSize)
	if !ok {
		*notes = append(*notes, "FunctionTableStream header is truncated; its tables are not used")
		return []FunctionTable{}
	}
	runtimeFunctionSize := uint32(amd64RuntimeFunctionSize)
	if a == arch.Arm64 {
		runtimeFunctionSize = arm64RuntimeFunctionSize
	}
	headerSize := base.ReadU32(header, 0)
	descriptorSize := base.ReadU32(header, 4)
	nativeSize := base.ReadU32(header, 8)
	entrySize := base.ReadU32(header, 12)
	if headerSize < rawFunctionTableHeaderSize || descriptorSize < rawFunctionTableDescSize || entrySize < runtimeFunctionSize {
		*notes = append(*notes, fmt.Sprintf("FunctionTableStream has header size %#x, descriptor size %#x, and entry size %#x, too small for its records; its tables are not used",
			headerSize, descriptorSize, entrySize))
		return []FunctionTable{}
	}
	count := min(base.ReadU32(header, 16), maxFunctionTables)
	offset := uint64(headerSize) + uint64(base.ReadU32(header, 20))
	tables := []FunctionTable{}
	for index := range count {
		raw, ok := readAt(stream, offset, rawFunctionTableDescSize)
		if !ok {
			*notes = append(*notes, fmt.Sprintf("FunctionTableStream holds %d of its %d tables; the rest are not used", index, count))
			break
		}
		minimum, maximum, tableBase := base.ReadU64(raw, 0), base.ReadU64(raw, 8), base.ReadU64(raw, 16)
		entriesAt := offset + uint64(descriptorSize) + uint64(nativeSize)
		entryCount := uint64(base.ReadU32(raw, 24))
		// Unlike ntoseye's unchecked sum, a sum past u64 (a corrupt count
		// with a huge entry size) counts as past the stream.
		entriesEnd, carry := bits.Add64(entriesAt, entryCount*uint64(entrySize), 0)
		if carry != 0 || entriesEnd > uint64(len(stream)) {
			*notes = append(*notes, fmt.Sprintf("function table %#x-%#x has %d entries, more than the stream holds; it and the tables after it are not used",
				minimum, maximum, entryCount))
			break
		}
		offset = entriesEnd + uint64(base.ReadU32(raw, 28))
		if minimum >= maximum {
			*notes = append(*notes, fmt.Sprintf("function table %#x-%#x covers no addresses; not used", minimum, maximum))
			continue
		}
		entries := []DynamicFunction{}
		for entry := range entryCount {
			at := entriesAt + entry*uint64(entrySize)
			function, ok := decodeDynamicFunction(data, stream, at, a, tableBase, memory)
			if ok && function.Begin < function.End {
				entries = append(entries, function)
			}
		}
		malformed := entryCount - uint64(len(entries))
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Begin < entries[j].Begin })
		end := uint32(0)
		kept := entries[:0]
		for _, entry := range entries {
			if entry.Begin >= end {
				end = entry.End
				kept = append(kept, entry)
			}
		}
		entries = kept
		if dropped := entryCount - uint64(len(entries)); dropped > 0 {
			*notes = append(*notes, fmt.Sprintf("function table %#x-%#x: %d of its %d entries are empty, overlap another, or have unwind data the dump did not capture (%d empty or not captured); they are not used",
				minimum, maximum, dropped, entryCount, malformed))
		}
		tables = append(tables, FunctionTable{Minimum: minimum, Maximum: maximum, Base: tableBase, Entries: entries})
	}
	return tables
}

// decodeDynamicFunction is the function entry at at of stream.
func decodeDynamicFunction(data, stream []byte, at uint64, a arch.Arch, tableBase uint64, memory *memoryMap) (DynamicFunction, bool) {
	begin, ok := u32At(stream, at)
	if !ok {
		return DynamicFunction{}, false
	}
	if a != arch.Arm64 {
		end, ok1 := u32At(stream, at+4)
		unwindData, ok2 := u32At(stream, at+8)
		return DynamicFunction{Begin: begin, End: end, UnwindData: unwindData}, ok1 && ok2
	}
	unwindData, ok := u32At(stream, at+4)
	if !ok {
		return DynamicFunction{}, false
	}
	var instructions uint32
	switch unwindData & 0b11 {
	case 0:
		xdata, carry := bits.Add64(tableBase, uint64(unwindData), 0)
		if carry != 0 {
			return DynamicFunction{}, false
		}
		header, ok := memory.readU32(data, xdata)
		if !ok {
			return DynamicFunction{}, false
		}
		instructions = header & 0x3ffff
	case 1, 2:
		instructions = (unwindData >> 2) & 0x7ff
	default:
		return DynamicFunction{}, false
	}
	if instructions > math.MaxUint32/4 {
		return DynamicFunction{}, false
	}
	end, carry := bits.Add32(begin, instructions*4, 0)
	if carry != 0 {
		return DynamicFunction{}, false
	}
	return DynamicFunction{Begin: begin, End: end, UnwindData: unwindData}, true
}

package dmp

// Kernel triage dumps (PAGEDU64 with DumpType 4, "minidumps" of the
// kernel): no physical memory, but the regions of virtual memory the
// kernel chose to capture. Ported from ntoseye's src/nt/dmp/triage.rs.

import (
	"bytes"
	"cmp"
	"slices"
	"unsafe"

	"github.com/jc-lab/go-minidump-parser/backend/debuggerdata"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
)

var signaturePAGEDU64 = []byte("PAGEDU64")

const dumpTypeTriage uint32 = 0x4

// DUMP_HEADER64 is a stable dump-container ABI. Derive its offsets from the
// SDK-sourced definition in structs.go.
const (
	offMajorVersion          = int(unsafe.Offsetof(Header64{}.MajorVersion))
	offMinorVersion          = int(unsafe.Offsetof(Header64{}.MinorVersion))
	offDirectoryTableBase    = int(unsafe.Offsetof(Header64{}.DirectoryTableBase))
	offPsLoadedModuleList    = int(unsafe.Offsetof(Header64{}.PsLoadedModuleList))
	offMachineImageType      = int(unsafe.Offsetof(Header64{}.MachineImageType))
	offNumberProcessors      = int(unsafe.Offsetof(Header64{}.NumberProcessors))
	offBugCheckCode          = int(unsafe.Offsetof(Header64{}.BugCheckCode))
	offBugCheckParameters    = int(unsafe.Offsetof(Header64{}.BugCheckCodeParameters))
	offKdDebuggerDataBlock   = int(unsafe.Offsetof(Header64{}.KdDebuggerDataBlock))
	offContextRecord         = int(unsafe.Offsetof(Header64{}.ContextRecordBuffer))
	offExceptionRecord       = int(unsafe.Offsetof(Header64{}.Exception))
	offDumpType              = int(unsafe.Offsetof(Header64{}.DumpType))
	offSystemTime            = int(unsafe.Offsetof(Header64{}.SystemTime))
	offSystemUpTime          = int(unsafe.Offsetof(Header64{}.SystemUpTime))
	offProductType           = int(unsafe.Offsetof(Header64{}.ProductType))
	offSuiteMask             = int(unsafe.Offsetof(Header64{}.SuiteMask))
	exceptionCode            = int(unsafe.Offsetof(ExceptionRecord64{}.ExceptionCode))
	exceptionFlags           = int(unsafe.Offsetof(ExceptionRecord64{}.ExceptionFlags))
	exceptionAddress         = int(unsafe.Offsetof(ExceptionRecord64{}.ExceptionAddress))
	exceptionNumParams       = int(unsafe.Offsetof(ExceptionRecord64{}.NumberParameters))
	exceptionInformation     = int(unsafe.Offsetof(ExceptionRecord64{}.ExceptionInformation))
	exceptionInformationSize = 15 * 8
)

// TRIAGE_DUMP64 field offsets (within the triage header, relative to
// 0x2000). Layout confirmed against Singularity RDK Dump.h and
// nforest/dumplib.
const (
	triageServicePackBuild      = 0x00
	triageSizeOfDump            = 0x04
	triageValidOffset           = 0x08
	triageContextOffset         = 0x0C
	triageExceptionOffset       = 0x10
	triageUnloadedDriversOffset = 0x18
	triagePrcbOffset            = 0x1C
	triageProcessOffset         = 0x20
	triageThreadOffset          = 0x24
	triageCallStackOffset       = 0x28
	triageSizeOfCallStack       = 0x2C
	triageDriverListOffset      = 0x30
	triageDriverCount           = 0x34
	triageStringPoolOffset      = 0x38
	triageStringPoolSize        = 0x3C
	triageBrokenDriverOffset    = 0x40
	triageOptions               = 0x44
	triageOptionOverflowed      = 0x0100
	triageTopOfStack            = 0x48
	triageDataPageAddress       = 0x60
	triageDataPageOffset        = 0x68
	triageDataPageSize          = 0x6C
	triageDebuggerDataOffset    = 0x70
	triageDebuggerDataSize      = 0x74
	triageDataBlocksOffset      = 0x78
	triageDataBlocksCount       = 0x7C
)

// Each TRIAGE_DATA_BLOCK is 16 bytes: Address(u64) + Offset(u32) +
// Size(u32).
const dataBlockSize = 16

// Driver list: DRIVER_ENTRY64 structures, 0x90 bytes each.
// Layout: NameOffset(u32) reserved[52] DllBase(u64) EntryPoint(u64)
// SizeOfImage(u64) reserved[48] CheckSum(u64) TimeDateStamp(u64)
const (
	driverEntrySize        = 0x90
	driverOffNameOffset    = 0x00
	driverOffDllBase       = 0x38
	driverOffSizeOfImage   = 0x48
	driverOffChecksum      = 0x80
	driverOffTimeDateStamp = 0x88
)

// Unloaded driver entry: DUMP_UNLOADED_DRIVERS64 (0x38 bytes)
// Layout: UNICODE_STRING64(16) DriverName(WCHAR[12]=24) StartAddress(u64)
// EndAddress(u64)
const (
	unloadedDriverEntrySize = 0x38
	unloadedDriverOffName   = 0x10
	unloadedDriverNameLen   = 12
	unloadedDriverOffStart  = 0x28
	unloadedDriverOffEnd    = 0x30
	maxUnloadedDrivers      = 50
	// unloadedDriversHeaderSize is the list's count, padded to 8.
	unloadedDriversHeaderSize = 8
)

// TriageBlock is a region of virtual memory a triage dump captured.
type TriageBlock struct {
	Address uint64
	// Offset is the file offset of the region's bytes.
	Offset uint64
	Size   uint32
}

// TriageDriver is a loaded driver, as a triage dump's driver list records
// it.
type TriageDriver struct {
	Name          string
	Base          uint64
	Size          uint32
	Checksum      uint32
	TimeDateStamp uint32
}

// ToModuleInfo is the driver as a loaded module.
func (d *TriageDriver) ToModuleInfo() guest.ModuleInfo {
	return guest.NewModuleInfo(d.Name, base.VirtAddr(d.Base), d.Size).
		WithTimeDateStamp(d.TimeDateStamp).
		WithChecksum(d.Checksum)
}

// TriagePrcbInfo is the main _KPRCB data of the crashed processor, as a
// triage dump recorded it.
type TriagePrcbInfo struct {
	// CurrentThread is the _KTHREAD running on the processor.
	CurrentThread   uint64 `json:"current_thread"`
	ProcessorNumber uint16 `json:"processor_number"`
	// Mhz is the processor's clock speed in MHz.
	Mhz uint32 `json:"mhz"`
	// CpuType is _KPRCB.CpuType, the processor family.
	CpuType uint8 `json:"cpu_type"`
	// VendorString is the CPU vendor (GenuineIntel, AuthenticAMD, ...).
	VendorString string `json:"vendor_string"`
}

// IsTriageDump reports whether data looks like a PAGEDU64 triage dump.
func IsTriageDump(data []byte) bool {
	return len(data) > header64Size+0x80 &&
		bytes.Equal(data[:8], signaturePAGEDU64) &&
		base.ReadU32(data, offDumpType) == dumpTypeTriage
}

// ParseTriage parses a kernel triage dump.
//
// It returns the same DmpInfo that the full-dump path produces (so
// DmpBackend works unchanged), plus the sorted block map for memory reads.
func ParseTriage(data []byte) (*DmpInfo, []TriageBlock, error) {
	if !IsTriageDump(data) {
		return nil, nil, base.InvalidDump("not a PAGEDU64 triage dump")
	}
	size := uint64(len(data))

	// --- DUMP_HEADER64 fields ---
	directoryTableBase := base.ReadU64(data, offDirectoryTableBase)
	numberProcessors := base.ReadU32(data, offNumberProcessors)
	bugCheckCode := base.ReadU32(data, offBugCheckCode)
	machineImageType := base.ReadU32(data, offMachineImageType)
	a, err := DumpArch(machineImageType)
	if err != nil {
		return nil, nil, err
	}
	bugCheckParameters := [4]uint64{
		base.ReadU64(data, offBugCheckParameters),
		base.ReadU64(data, offBugCheckParameters+8),
		base.ReadU64(data, offBugCheckParameters+16),
		base.ReadU64(data, offBugCheckParameters+24),
	}

	// --- TRIAGE_DUMP64 directory (at offset 0x2000) ---
	// Read header fields from the triage struct (field offsets are relative
	// to 0x2000), but the VALUES of all offset fields are absolute file
	// offsets.
	triageHdr := data[header64Size:]

	// Prefer the triage-specific ContextOffset over the DUMP_HEADER64 fixed
	// position — in practice they point to the same data, but the triage
	// offset is authoritative for minidumps.
	ctxOffset := uint64(base.ReadU32(triageHdr, triageContextOffset))
	// The context must reach at least as far as its program counter.
	pcEnd := uint64(0)
	if pc, ok := a.RegisterMap().Info(a.PcRegister()); ok {
		pcEnd = uint64(pc.Offset + pc.Size)
	}
	if ctxOffset == 0 || ctxOffset+pcEnd > size {
		ctxOffset = uint64(offContextRecord)
	}
	if size < ctxOffset+pcEnd {
		return nil, nil, base.InvalidDump("dump too small for context record")
	}
	context := RegisterFileFromContext(a, data[ctxOffset:])

	callStackOffset := uint64(base.ReadU32(triageHdr, triageCallStackOffset))
	sizeOfCallStack := base.ReadU32(triageHdr, triageSizeOfCallStack)
	topOfStack := base.ReadU64(triageHdr, triageTopOfStack)
	dataBlocksOffset := uint64(base.ReadU32(triageHdr, triageDataBlocksOffset))
	dataBlocksCount := uint64(base.ReadU32(triageHdr, triageDataBlocksCount))

	// --- Build the block map ---

	// Validate data block bounds before allocating, to avoid OOM on
	// malformed dumps with a huge data_blocks_count.
	blocksEnd := dataBlocksOffset + dataBlocksCount*dataBlockSize
	if blocksEnd > size {
		return nil, nil, base.InvalidDump("data blocks extend past dump file")
	}
	if dataBlocksCount > 0 && dataBlocksOffset < uint64(header64Size) {
		return nil, nil, base.InvalidDump("data blocks offset falls inside the dump header")
	}

	blocks := make([]TriageBlock, 0, dataBlocksCount+1)

	// Add the call stack as a memory region (with the same bounds check that
	// data blocks receive below). callStackOffset is an absolute file
	// offset.
	//
	// TopOfStack is the stack pointer the capture started at, the stack's
	// lowest captured address: the call stack is [TopOfStack,
	// TopOfStack+SizeOfCallStack). Deviation from ntoseye, which maps it
	// below TopOfStack. Checked against real Windows 10/11 triage dumps:
	// TopOfStack equals the header context's rsp when the capture started
	// there, and the frame pointers the call stack holds point into
	// [TopOfStack, TopOfStack+SizeOfCallStack), never below it.
	var callStack *TriageCallStack
	if sizeOfCallStack > 0 && callStackOffset > 0 &&
		topOfStack != 0 && topOfStack+uint64(sizeOfCallStack) > topOfStack &&
		callStackOffset+uint64(sizeOfCallStack) <= size {
		callStack = &TriageCallStack{TopOfStack: topOfStack, Size: sizeOfCallStack}
		blocks = append(blocks, TriageBlock{
			Address: topOfStack,
			Offset:  callStackOffset,
			Size:    sizeOfCallStack,
		})
	}

	// Parse TRIAGE_DATA_BLOCK entries (dataBlocksOffset is an absolute file
	// offset, so read entries directly from data).
	for i := range dataBlocksCount {
		at := int(dataBlocksOffset + i*dataBlockSize)
		address := base.ReadU64(data, at)
		offset := uint64(base.ReadU32(data, at+8))
		blockSize := base.ReadU32(data, at+12)

		if blockSize == 0 || offset+uint64(blockSize) > size {
			continue
		}
		blocks = append(blocks, TriageBlock{Address: address, Offset: offset, Size: blockSize})
	}

	// DataPage: a contiguous region of additional memory captured alongside
	// the call stack and data blocks.
	dpAddress := base.ReadU64(triageHdr, triageDataPageAddress)
	dpOffset := uint64(base.ReadU32(triageHdr, triageDataPageOffset))
	dpSize := base.ReadU32(triageHdr, triageDataPageSize)
	if dpSize > 0 && dpOffset+uint64(dpSize) <= size && dpAddress != 0 {
		blocks = append(blocks, TriageBlock{Address: dpAddress, Offset: dpOffset, Size: dpSize})
	}

	slices.SortStableFunc(blocks, func(x, y TriageBlock) int { return cmp.Compare(x.Address, y.Address) })
	// Of blocks at one address keep the first, grown to the largest's
	// size and offset.
	deduped := blocks[:0]
	for _, b := range blocks {
		if n := len(deduped); n > 0 && deduped[n-1].Address == b.Address {
			if b.Size > deduped[n-1].Size {
				deduped[n-1].Size = b.Size
				deduped[n-1].Offset = b.Offset
			}
			continue
		}
		deduped = append(deduped, b)
	}
	blocks = deduped

	exception := parseExceptionRecord(data, triageHdr)

	servicePackBuild := base.ReadU32(triageHdr, triageServicePackBuild)

	systemInfo := &DmpSystemInfo{
		MajorVersion:     base.ReadU32(data, offMajorVersion),
		MinorVersion:     base.ReadU32(data, offMinorVersion),
		SystemTime:       int64(base.ReadU64(data, offSystemTime)),
		SystemUpTime:     int64(base.ReadU64(data, offSystemUpTime)),
		ProductType:      base.ReadU32(data, offProductType),
		SuiteMask:        base.ReadU32(data, offSuiteMask),
		MachineImageType: machineImageType,
		ServicePackBuild: servicePackBuild,
	}

	unloadedDrivers := parseUnloadedDrivers(data, triageHdr)
	debuggerData := parseDebuggerData(data, triageHdr)

	info := &DmpInfo{
		DirectoryTableBase: directoryTableBase,
		BugCheckCode:       bugCheckCode,
		BugCheckParameters: bugCheckParameters,
		NumberProcessors:   ClampProcessors(numberProcessors),
		IsTriage:           true,
		PsLoadedModuleList: base.ReadU64(data, offPsLoadedModuleList),
		Exception:          exception,
		SystemInfo:         systemInfo,
		UnloadedDrivers:    unloadedDrivers,
		// The tagged blocks follow the triage data, which SizeOfDump
		// bounds; the TRGD signature at ValidOffset is its last word.
		TaggedBlocks:         TaggedBlocksAt(data, uint64(base.ReadU32(triageHdr, triageSizeOfDump))),
		BrokenDriver:         parseBrokenDriver(data, triageHdr),
		TriageOverflowed:     base.ReadU32(triageHdr, triageOptions)&triageOptionOverflowed != 0,
		TriageSignatureValid: triageSignatureValid(data, triageHdr),
		Context:              context,
		TriageCallStack:      callStack,
		TriageDebuggerData:   embeddedDebuggerData(data, triageHdr),
	}
	if block := base.ReadU64(data, offKdDebuggerDataBlock); block != 0 {
		info.DebuggerDataBlock = &block
	}

	// Extract EPROCESS / ETHREAD snapshots if the embedded KDDEBUGGER_DATA64
	// tells us their sizes.
	if debuggerData != nil {
		info.OffsetPrcbContext = debuggerData.offsetPrcbContext
		info.KernBase = debuggerData.kernBase
		info.TriageProcessSnapshot = extractSnapshot(data, uint64(base.ReadU32(triageHdr, triageProcessOffset)), uint64(debuggerData.sizeEprocess))
		info.TriageThreadSnapshot = extractSnapshot(data, uint64(base.ReadU32(triageHdr, triageThreadOffset)), uint64(debuggerData.sizeEthread))
		info.TriagePrcbInfo = parsePrcbInfo(data, triageHdr, debuggerData)
	}

	return info, blocks, nil
}

// ParseDrivers parses the driver list from a triage dump.
//
// Each DRIVER_ENTRY64 is 0x90 bytes with NameOffset at +0x00, DllBase at
// +0x38, SizeOfImage at +0x48, and TimeDateStamp at +0x88. NameOffset
// points into the string pool (null-terminated UTF-16LE strings).
func ParseDrivers(data []byte) []TriageDriver {
	size := uint64(len(data))
	// The four header fields below end at 0x40 into the triage header.
	if size < uint64(header64Size+triageStringPoolSize+4) {
		return nil
	}

	// Read header fields from the triage struct (field offsets are relative
	// to 0x2000), but the VALUES are absolute file offsets — index data,
	// not the triage slice.
	triageHdr := data[header64Size:]
	dlOffset := uint64(base.ReadU32(triageHdr, triageDriverListOffset))
	dlCount := uint64(base.ReadU32(triageHdr, triageDriverCount))
	spOffset := uint64(base.ReadU32(triageHdr, triageStringPoolOffset))
	spSize := uint64(base.ReadU32(triageHdr, triageStringPoolSize))

	if dlOffset >= size || spOffset >= size || dlCount == 0 || dlCount > 4096 {
		return nil
	}

	drivers := make([]TriageDriver, 0, dlCount)
	for i := range dlCount {
		entryOff := dlOffset + i*driverEntrySize
		if entryOff+driverEntrySize > size {
			break
		}
		entry := int(entryOff)

		driverBase := base.ReadU64(data, entry+driverOffDllBase)
		if driverBase>>48 != 0xFFFF {
			break
		}

		driverSize := base.ReadU32(data, entry+driverOffSizeOfImage)
		checksum := base.ReadU32(data, entry+driverOffChecksum)
		timeDateStamp := base.ReadU32(data, entry+driverOffTimeDateStamp)
		nameOffset := uint64(base.ReadU32(data, entry+driverOffNameOffset))

		name, _ := readStringPoolEntry(data, spOffset, spSize, nameOffset)
		if name == "" {
			break
		}

		drivers = append(drivers, TriageDriver{
			Name:          name,
			Base:          driverBase,
			Size:          driverSize,
			Checksum:      checksum,
			TimeDateStamp: timeDateStamp,
		})
	}
	return drivers
}

func readStringPoolEntry(data []byte, spOffset, spSize, nameOffset uint64) (string, bool) {
	// NameOffset is an absolute file offset. Each entry is:
	//   u32(char_count)  WCHAR[char_count]  \0  [padding]
	pos := nameOffset
	spEnd := min(spOffset+spSize, uint64(len(data)))
	if pos < spOffset || pos+4 > spEnd {
		return "", false
	}
	charCount := uint64(base.ReadU32(data, int(pos)))
	if charCount == 0 || charCount > 500 || pos+4+charCount*2 > spEnd {
		return "", false
	}
	name := base.Utf16leNulTerminated(data[pos+4 : pos+4+charCount*2])
	return name, name != ""
}

// triageSignatureValid reports whether the DGRT ('TRGD' LE) integrity
// signature at the offset stored in ValidOffset is intact. An absent offset
// is not a mismatch, but one past the end of the file is: the signature is
// the last word of the triage data, so a truncated file loses it first.
func triageSignatureValid(data, triageHdr []byte) bool {
	validOffset := uint64(base.ReadU32(triageHdr, triageValidOffset))
	return validOffset == 0 ||
		(validOffset+4 <= uint64(len(data)) && string(data[validOffset:validOffset+4]) == "TRGD")
}

func parseBrokenDriver(data, triageHdr []byte) *string {
	nameOffset := uint64(base.ReadU32(triageHdr, triageBrokenDriverOffset))
	if nameOffset == 0 {
		return nil
	}
	spOffset := uint64(base.ReadU32(triageHdr, triageStringPoolOffset))
	spSize := uint64(base.ReadU32(triageHdr, triageStringPoolSize))
	name, ok := readStringPoolEntry(data, spOffset, spSize, nameOffset)
	if !ok {
		return nil
	}
	return &name
}

func parseExceptionRecord(data, triageHdr []byte) *DmpException {
	// Try triage-specific exception offset first, fall back to header
	// position.
	size := uint64(len(data))
	excOffset := uint64(base.ReadU32(triageHdr, triageExceptionOffset))
	var excBuf []byte
	switch {
	case excOffset > 0 && excOffset+uint64(exceptionInformation+exceptionInformationSize) <= size:
		excBuf = data[excOffset:]
	case size >= uint64(offExceptionRecord+exceptionInformation+exceptionInformationSize):
		excBuf = data[offExceptionRecord:]
	default:
		return nil
	}

	code := base.ReadU32(excBuf, exceptionCode)
	address := base.ReadU64(excBuf, exceptionAddress)
	if code == 0 && address == 0 {
		return nil
	}

	nParams := min(int(base.ReadU32(excBuf, exceptionNumParams)), 15)
	parameters := make([]uint64, nParams)
	for i := range parameters {
		parameters[i] = base.ReadU64(excBuf, exceptionInformation+i*8)
	}

	return &DmpException{
		Code:       code,
		Flags:      base.ReadU32(excBuf, exceptionFlags),
		Address:    address,
		Parameters: parameters,
	}
}

func extractSnapshot(data []byte, offset, size uint64) []byte {
	if offset == 0 || size == 0 {
		return nil
	}
	end := offset + size
	if end > uint64(len(data)) {
		return nil
	}
	return bytes.Clone(data[offset:end])
}

// debuggerDataFields are the fields of the embedded KDDEBUGGER_DATA64 blob
// a triage dump needs: the kernel base, the _EPROCESS, _ETHREAD and PRCB
// sizes, and the offsets of the PRCB fields (context, current thread, clock
// speed, ...) that per-processor reads need.
type debuggerDataFields struct {
	kernBase                *uint64
	offsetPrcbContext       *uint16
	sizeEprocess            uint16
	sizeEthread             uint16
	sizePrcb                uint16
	offsetPrcbCurrentThread uint16
	offsetPrcbMhz           uint16
	offsetPrcbCpuType       uint16
	offsetPrcbVendorString  uint16
	offsetPrcbNumber        uint16
}

// parseDebuggerData reads debuggerDataFields from the dump's embedded
// KDDEBUGGER_DATA64; nil when the dump has no blob, the blob ends before
// OffsetPrcbContext, or it runs past the end of the file.
// embeddedDebuggerData is a copy of the KDDEBUGGER_DATA64 blob the triage
// dump embeds, nil when it has none or it runs past the file.
func embeddedDebuggerData(data, triageHdr []byte) []byte {
	offset := uint64(base.ReadU32(triageHdr, triageDebuggerDataOffset))
	size := uint64(base.ReadU32(triageHdr, triageDebuggerDataSize))
	if offset == 0 || size == 0 || offset+size > uint64(len(data)) {
		return nil
	}
	return slices.Clone(data[offset : offset+size])
}

func parseDebuggerData(data, triageHdr []byte) *debuggerDataFields {
	offset := uint64(base.ReadU32(triageHdr, triageDebuggerDataOffset))
	size := uint64(base.ReadU32(triageHdr, triageDebuggerDataSize))
	minSize := uint64(unsafe.Offsetof(debuggerdata.KdDebuggerData64{}.OffsetPrcbContext) + 2)
	if offset == 0 || size < minSize {
		return nil
	}
	if offset+size > uint64(len(data)) {
		return nil
	}

	// Read individual fields at their offsets rather than decoding the
	// whole struct. Every field read lies before OffsetPrcbContext, which
	// the checks above keep within the file.
	at := func(fieldOffset uintptr) int { return int(offset) + int(fieldOffset) }
	u16 := func(fieldOffset uintptr) uint16 {
		value, _ := base.GetU16(data, at(fieldOffset))
		return value
	}
	var kd debuggerdata.KdDebuggerData64

	fields := &debuggerDataFields{
		sizeEprocess:            u16(unsafe.Offsetof(kd.SizeEprocess)),
		sizeEthread:             u16(unsafe.Offsetof(kd.SizeEthread)),
		sizePrcb:                u16(unsafe.Offsetof(kd.SizePrcb)),
		offsetPrcbCurrentThread: u16(unsafe.Offsetof(kd.OffsetPrcbCurrentThread)),
		offsetPrcbMhz:           u16(unsafe.Offsetof(kd.OffsetPrcbMhz)),
		offsetPrcbCpuType:       u16(unsafe.Offsetof(kd.OffsetPrcbCpuType)),
		offsetPrcbVendorString:  u16(unsafe.Offsetof(kd.OffsetPrcbVendorString)),
		offsetPrcbNumber:        u16(unsafe.Offsetof(kd.OffsetPrcbNumber)),
	}
	if kernBase, _ := base.GetU64(data, at(unsafe.Offsetof(kd.KernBase))); kernBase >= 0xfffff800_00000000 {
		fields.kernBase = &kernBase
	}
	if prcbContext := u16(unsafe.Offsetof(kd.OffsetPrcbContext)); prcbContext > 0 {
		fields.offsetPrcbContext = &prcbContext
	}
	return fields
}

func parsePrcbInfo(data, triageHdr []byte, dd *debuggerDataFields) *TriagePrcbInfo {
	prcbOffset := uint64(base.ReadU32(triageHdr, triagePrcbOffset))
	if prcbOffset == 0 || dd.sizePrcb == 0 {
		return nil
	}
	prcbSize := int(dd.sizePrcb)
	if prcbOffset+uint64(prcbSize) > uint64(len(data)) {
		return nil
	}
	prcb := data[prcbOffset:]

	info := &TriagePrcbInfo{}
	if off := int(dd.offsetPrcbCurrentThread); off > 0 && off+8 <= prcbSize {
		info.CurrentThread = base.ReadU64(prcb, off)
	}
	if off := int(dd.offsetPrcbNumber); off > 0 && off+2 <= prcbSize {
		info.ProcessorNumber = base.ReadU16(prcb, off)
	}
	if off := int(dd.offsetPrcbMhz); off > 0 && off+4 <= prcbSize {
		info.Mhz = base.ReadU32(prcb, off)
	}
	// _KPRCB.CpuType is a UCHAR; the byte after it is CpuID.
	if off := int(dd.offsetPrcbCpuType); off > 0 && off < prcbSize {
		info.CpuType = prcb[off]
	}
	if off := int(dd.offsetPrcbVendorString); off > 0 && off+13 <= prcbSize {
		info.VendorString = base.CStringLossy(prcb[off : off+13])
	}
	return info
}

// parseUnloadedDrivers reads the triage dump's unloaded-driver list: a
// ULONG count (padded to 8 bytes), then that many DUMP_UNLOADED_DRIVERS64
// entries (UNICODE_STRING64 Name, WCHAR DriverName[12], StartAddress,
// EndAddress).
//
// Deviation from ntoseye, whose parse_unloaded_drivers reads the entries
// from the list's start: there the count is the first entry's name length
// and every field lands 8 bytes early (names read from the Buffer pointer).
// Checked against real Windows 10/11 triage dumps.
func parseUnloadedDrivers(data, triageHdr []byte) []UnloadedDriver {
	offset := uint64(base.ReadU32(triageHdr, triageUnloadedDriversOffset))
	if offset == 0 || offset+unloadedDriversHeaderSize > uint64(len(data)) {
		return nil
	}
	count := min(uint64(base.ReadU32(data, int(offset))), maxUnloadedDrivers)
	offset += unloadedDriversHeaderSize

	var drivers []UnloadedDriver
	for i := range count {
		entryOff := offset + i*unloadedDriverEntrySize
		if entryOff+unloadedDriverEntrySize > uint64(len(data)) {
			break
		}
		entry := int(entryOff)

		start := base.ReadU64(data, entry+unloadedDriverOffStart)
		end := base.ReadU64(data, entry+unloadedDriverOffEnd)
		if start == 0 && end == 0 {
			break
		}

		nameStart := entry + unloadedDriverOffName
		name := base.Utf16leNulTerminated(data[nameStart : nameStart+unloadedDriverNameLen*2])
		if name == "" {
			break
		}

		drivers = append(drivers, UnloadedDriver{Name: name, StartAddress: start, EndAddress: end})
	}
	return drivers
}

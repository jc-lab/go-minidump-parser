package pe

// PE image access independent of any guest: the demand-read PeImage, header
// and section reads, hybrid code layouts, base relocations, and mapping an
// on-disk image file to its in-memory layout. Ported from ntoseye's
// src/nt/pe.rs.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
)

// PeImage is a module image addressed by RVA. An on-disk image (or any
// buffer already in its mapped layout) is complete; an image read from guest
// memory is demand-read in imageBlock-sized blocks and keeps every block it
// has read, so a stack walk costs the blocks its lookups touch rather than
// the whole .pdata/.rdata of the module.
//
// A PeImage is safe for concurrent use.
type PeImage struct {
	size int
	// complete holds every byte of a complete image; nil for a lazy one.
	complete []byte
	lazy     *lazyImage
}

// imageBlock is one memory request; a block never straddles a page, so a
// block is either readable or not as a whole.
const imageBlock = 0x800

type lazyImage struct {
	// headers is the header page, read up front.
	headers []byte
	// read reads len(buf) bytes of the image at an RVA.
	read func(rva int, buf []byte) error
	mu   sync.Mutex
	// blocks by index. A block the target refused (paged out) is not
	// recorded, so it is asked for again on the next lookup.
	blocks map[int][]byte
}

// CompleteImage wraps fully-available bytes in the image's mapped (RVA)
// layout, e.g. an on-disk image mapped by PeImageFromFileBytes. The image
// keeps bytes; the caller must not modify them afterwards.
func CompleteImage(bytes []byte) *PeImage {
	if bytes == nil {
		bytes = []byte{}
	}
	return &PeImage{size: len(bytes), complete: bytes}
}

func (p *PeImage) String() string {
	return fmt.Sprintf("PeImage{size: %#x, complete: %t}", p.size, p.IsComplete())
}

// Size is the image's size in bytes: SizeOfImage for an image read from
// memory, the buffer's length for a complete one. Every RVA below it is in
// bounds (though a lazy image's block may still be unreadable).
func (p *PeImage) Size() int { return p.size }

// Headers are the bytes the headers parse from: the whole image when
// complete, otherwise the header page. Directories past the headers are not
// in here; read them through Read. The slice must not be modified.
func (p *PeImage) Headers() []byte {
	if p.lazy != nil {
		return p.lazy.headers
	}
	return p.complete
}

// DecodeHeaders decodes the image's headers (see DecodeHeaders).
func (p *PeImage) DecodeHeaders() (*PeHeaders, error) {
	return DecodeHeaders(p.Headers())
}

// IsComplete reports whether every byte is known up front (an on-disk
// image); a lazy image can always still hit a paged-out block.
func (p *PeImage) IsComplete() bool { return p.lazy == nil }

// IsPresent reports whether [at, at+length) is in bounds and readable.
func (p *PeImage) IsPresent(at, length int) bool {
	_, ok := p.Read(at, length)
	return ok
}

// Read is length bytes at RVA at, or ok=false when out of bounds or any
// block of the range is unreadable (paged out). Blocks are fetched on first
// use. The returned slice may alias the image and must not be modified.
func (p *PeImage) Read(at, length int) ([]byte, bool) {
	if at < 0 || length < 0 {
		return nil, false
	}
	end := at + length
	if end < at || end > p.size {
		return nil, false
	}
	if p.lazy == nil {
		return p.complete[at:end:end], true
	}
	if length == 0 {
		return []byte{}, true
	}
	lazy := p.lazy
	lazy.mu.Lock()
	defer lazy.mu.Unlock()
	out := make([]byte, 0, length)
	for index := at / imageBlock; index <= (end-1)/imageBlock; index++ {
		block, ok := lazy.blocks[index]
		if !ok {
			block, ok = lazy.fetch(index, p.size)
			if !ok {
				return nil, false
			}
			lazy.blocks[index] = block
		}
		start := max(at-index*imageBlock, 0)
		stop := min(end-index*imageBlock, len(block))
		out = append(out, block[start:stop]...)
	}
	return out, true
}

func (l *lazyImage) fetch(index, size int) ([]byte, bool) {
	start := index * imageBlock
	block := make([]byte, min(imageBlock, size-start))
	if err := l.read(start, block); err != nil {
		return nil, false
	}
	return block, true
}

// CodeLayout is the image's CodeLayout, or ok=false when its headers name no
// machine this package decodes or the layout does not read. Its metadata
// pointer is relocated to the header's ImageBase, which the loader rewrites
// to where it mapped the image, so an in-memory image and its file both
// resolve it.
func (p *PeImage) CodeLayout() (*CodeLayout, bool) {
	headers, err := p.DecodeHeaders()
	if err != nil {
		return nil, false
	}
	imageBase := headers.Optional.ImageBase
	layout, err := ReadCodeLayout(imageBase, func(rva uint64, buf []byte) error {
		if rva > uint64(p.size) {
			return base.BadVirtualAddress(imageBase + rva)
		}
		bytes, ok := p.Read(int(rva), len(buf))
		if !ok {
			return base.BadVirtualAddress(imageBase + rva)
		}
		copy(buf, bytes)
		return nil
	})
	if err != nil || layout == nil {
		return nil, false
	}
	return layout, true
}

// RuntimeFunctionTable is the RVA range [start, end) of the runtime
// functions (.pdata, an array of RUNTIME_FUNCTION) for the image's code of
// machine: the exception directory, or in a hybrid image the table for the
// other instruction set (see CodeLayout.RuntimeFunctions). layout may be nil
// for an image without one (then the exception directory is used). ok=false
// when the image has none. Read the entries through Read.
//
// Ported from ntoseye's nt/unwind.rs (runtime_functions), which the unwinder
// builds on.
func (p *PeImage) RuntimeFunctionTable(layout *CodeLayout, machine base.CodeMachine) (start, end int, ok bool) {
	headers, err := p.DecodeHeaders()
	if err != nil {
		return 0, 0, false
	}
	var exception *RvaSize
	if directory, ok := headers.Directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION); ok {
		exception = &RvaSize{RVA: directory.RVA, Size: directory.Size}
	}
	table := exception
	if layout != nil {
		table = layout.RuntimeFunctions(machine, exception)
	}
	if table == nil || table.Size == 0 {
		return 0, 0, false
	}
	start = int(table.RVA)
	return start, start + int(table.Size), true
}

// ReadLoaded fills buf with the bytes at rva of this image, an image file
// (ReadPeImageFromFile), as the loader maps it at loadBase: relocated there,
// with the header's ImageBase rewritten to say so. Only bytes that loading
// leaves as the file has them are read: the headers and the sections the
// image does not write, less what the loader fills in (loaderWritten).
// Returns how many leading bytes of buf were filled; fewer than its length
// means the next byte is not one of them.
func (p *PeImage) ReadLoaded(loadBase uint64, rva int, buf []byte) int {
	headers, err := p.DecodeHeaders()
	if err != nil || rva < 0 {
		return 0
	}
	length := min(p.loadedAsFile(headers, rva), len(buf))
	if length == 0 {
		return 0
	}
	// An address the loader relocates may start up to seven bytes before
	// the range or end up to seven after it, and is relocated whole.
	start := max(rva-7, 0)
	end := min(rva+length+7, p.size)
	read, ok := p.Read(start, end-start)
	if !ok {
		return 0
	}
	window := bytes.Clone(read)
	delta := loadBase - headers.Optional.ImageBase
	if delta != 0 {
		if directory, ok := headers.Directory(IMAGE_DIRECTORY_ENTRY_BASERELOC); ok {
			if relocations, ok := p.Read(int(directory.RVA), int(directory.Size)); ok {
				ApplyBaseRelocations(relocations, delta, uint32(start), window)
			}
		}
	}
	if fieldStart, fieldEnd, ok := imageBaseField(p.Headers()); ok {
		var value [8]byte
		binary.LittleEndian.PutUint64(value[:], loadBase)
		for i, at := 0, fieldStart; at < fieldEnd; i, at = i+1, at+1 {
			if slot := at - start; slot >= 0 && slot < len(window) {
				window[slot] = value[i]
			}
		}
	}
	copy(buf[:length], window[rva-start:rva-start+length])
	return length
}

// rvaSpan is a half-open RVA range.
type rvaSpan struct{ start, end uint64 }

func (s rvaSpan) contains(rva uint64) bool { return s.start <= rva && rva < s.end }

// loadedAsFile is how many bytes from rva on loading leaves as this image
// file has them (see ReadLoaded); 0 when the byte at rva is not one. A
// writable section holds what the process wrote, not the file's values. A
// section is mapped to the next multiple of the section alignment, its
// bytes past the file's zero.
func (p *PeImage) loadedAsFile(headers *PeHeaders, rva int) int {
	alignment := uint64(max(headers.Optional.SectionAlignment, 1))
	mappedEnd := func(end uint64) uint64 { return (end + alignment - 1) / alignment * alignment }
	at := uint64(rva)
	var end uint64
	if at < mappedEnd(uint64(headers.Optional.SizeOfHeaders)) {
		end = mappedEnd(uint64(headers.Optional.SizeOfHeaders))
	} else {
		found := false
		var characteristics uint32
		for _, section := range headers.Sections {
			start := uint64(section.VirtualAddress)
			sectionEnd := mappedEnd(uint64(saturatingAdd32(section.VirtualAddress,
				max(section.VirtualSize, section.SizeOfRawData))))
			if start <= at && at < sectionEnd {
				found, characteristics, end = true, section.Characteristics, sectionEnd
				break
			}
		}
		if !found || characteristics&IMAGE_SCN_MEM_WRITE != 0 {
			return 0
		}
	}
	end = min(end, uint64(p.size))
	for _, written := range p.loaderWritten(headers) {
		if written.contains(at) {
			return 0
		}
		if written.start > at {
			end = min(end, written.start)
		}
	}
	if end <= at {
		return 0
	}
	return int(end - at)
}

// loaderWritten is the RVA ranges of this image file that the loader writes
// in sections the image does not: the import address table, which it
// binds, and the function pointers its load config names for the
// control-flow guard checks and dispatches, which it points at the
// system's.
func (p *PeImage) loaderWritten(headers *PeHeaders) []rvaSpan {
	directory := func(index int) (rvaSpan, bool) {
		entry, ok := headers.Directory(index)
		if !ok || entry.RVA == 0 || entry.Size == 0 {
			return rvaSpan{}, false
		}
		return rvaSpan{uint64(entry.RVA), uint64(entry.RVA) + uint64(entry.Size)}, true
	}
	var written []rvaSpan
	if iat, ok := directory(IMAGE_DIRECTORY_ENTRY_IAT); ok {
		written = append(written, iat)
	}
	config, ok := directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
	if !ok {
		return written
	}
	fields, width := loadConfig32LoaderPointers[:], 4
	if headers.IsPe32Plus() {
		fields, width = loadConfigLoaderPointers[:], 8
	}
	read := func(at uint64, width int) (uint64, bool) {
		if at > uint64(p.size) {
			return 0, false
		}
		bytes, ok := p.Read(int(at), width)
		if !ok {
			return 0, false
		}
		var value [8]byte
		copy(value[:], bytes)
		return binary.LittleEndian.Uint64(value[:]), true
	}
	size, ok := read(config.start, 4)
	if !ok {
		return written
	}
	imageBase := headers.Optional.ImageBase
	for _, field := range fields {
		if size < uint64(field+width) {
			continue
		}
		slot, ok := read(config.start+uint64(field), width)
		if !ok || slot == 0 || slot < imageBase {
			continue
		}
		start := slot - imageBase
		end := start + uint64(width)
		if end < start {
			end = ^uint64(0)
		}
		written = append(written, rvaSpan{start, end})
	}
	return written
}

// peHeaderProbe is how many bytes of a module's headers are read before the
// section table's end is known. A normally linked image keeps its DOS stub,
// NT headers, and section table well inside this; only an image whose table
// runs past it costs a second read.
const peHeaderProbe = 0x400

// PeHeadersEnd is where the section table of the headers in probe ends, or
// ok=false when the NT headers themselves extend past the probe. A buffer
// that is not a PE ends at the probe: reading more of it changes nothing.
func PeHeadersEnd(probe []byte) (int, bool) {
	if len(probe) < 0x40 || string(probe[:2]) != "MZ" {
		return len(probe), true
	}
	lfanew := int(base.ReadU32(probe, 0x3c))
	if lfanew+24 > len(probe) {
		return 0, false
	}
	nt := probe[lfanew : lfanew+24]
	if string(nt[:4]) != "PE\x00\x00" {
		return len(probe), true
	}
	sections := int(base.ReadU16(nt, 6))
	optional := int(base.ReadU16(nt, 20))
	return lfanew + 24 + optional + sections*40, true
}

// ReadPeHeaderPage reads the headers of the module at baseAddress into a
// page-sized buffer, with a probe-sized first read and a second only when
// the section table extends past it. The page tail beyond the table stays
// zero; nothing in it is consulted.
func ReadPeHeaderPage(baseAddress base.VirtAddr, memory base.MemoryReader) ([]byte, error) {
	return readPeHeaderPageWith(func(rva uint64, buf []byte) error {
		return memory.ReadVirtual(baseAddress+base.VirtAddr(rva), buf)
	})
}

// readPeHeaderPageWith is ReadPeHeaderPage over a reader addressed by RVA.
func readPeHeaderPageWith(read func(rva uint64, buf []byte) error) ([]byte, error) {
	page := make([]byte, base.PageSize)
	if err := read(0, page[:peHeaderProbe]); err != nil {
		return nil, err
	}
	end, ok := PeHeadersEnd(page[:peHeaderProbe])
	if !ok {
		end = int(base.PageSize)
	}
	end = min(end, int(base.PageSize))
	if end > peHeaderProbe {
		if err := read(peHeaderProbe, page[peHeaderProbe:end]); err != nil {
			return nil, err
		}
	}
	return page, nil
}

const (
	// loadConfigChpeMetadata is CHPEMetadataPointer in
	// IMAGE_LOAD_CONFIG_DIRECTORY64: a virtual address, relocated like the
	// image.
	loadConfigChpeMetadata = 0xc8
	// loadConfig32ChpeMetadata is the same pointer in
	// IMAGE_LOAD_CONFIG_DIRECTORY32, 4 bytes wide.
	loadConfig32ChpeMetadata = 0x7c
	// maxCodeRanges is more range entries than any image has; bounds a
	// corrupt count.
	maxCodeRanges = 1 << 16
	// arm64ecMetadataExtraRfe is where IMAGE_ARM64EC_METADATA keeps
	// ExtraRFETable (+0x40) and ExtraRFETableSize (+0x44).
	arm64ecMetadataExtraRfe = 0x40
	arm64ecMetadataSize     = 0x48
)

// loadConfigLoaderPointers are the IMAGE_LOAD_CONFIG_DIRECTORY64 fields that
// hold the address of a function pointer the loader fills:
// GuardCFCheckFunctionPointer, GuardCFDispatchFunctionPointer,
// GuardRFFailureRoutineFunctionPointer,
// GuardRFVerifyStackPointerFunctionPointer, the three XFG check and dispatch
// pointers, and GuardMemcpyFunctionPointer.
var loadConfigLoaderPointers = [8]int{0x70, 0x78, 0xd8, 0xe8, 0x118, 0x120, 0x128, 0x138}

// loadConfig32LoaderPointers are the same fields in
// IMAGE_LOAD_CONFIG_DIRECTORY32, 4 bytes wide.
var loadConfig32LoaderPointers = [8]int{0x48, 0x4c, 0x84, 0x90, 0xac, 0xb0, 0xb4, 0xbc}

// RvaSize is an RVA and a size in bytes, as a data directory gives a table.
type RvaSize struct {
	RVA  uint32
	Size uint32
}

type codeRange struct {
	start, end uint32
	machine    base.CodeMachine
}

// CodeLayout says which instruction set each part of an image holds: the
// header's machine, and for a hybrid image, the code-range map in its load
// config. An ARM64X or ARM64EC image's map (IMAGE_ARM64EC_METADATA) types
// each range ARM64, ARM64EC, or AMD64; an ARM64EC image's header says AMD64
// though most of its code is ARM64. A CHPE x86 image
// (IMAGE_CHPE_METADATA_X86, the x86 system DLLs of ARM64 Windows) marks the
// ranges compiled to native ARM64 code.
type CodeLayout struct {
	machine base.CodeMachine
	// ranges, sorted by start.
	ranges []codeRange
	// extraRuntimeFunctions is an ARM64EC or ARM64X image's second
	// runtime-function table (ExtraRFETable), for the code the header's
	// machine does not describe; see RuntimeFunctions.
	extraRuntimeFunctions *RvaSize
}

// Machine is the machine the image header names.
func (l *CodeLayout) Machine() base.CodeMachine { return l.machine }

// MachineAt is the instruction set of the code at rva.
func (l *CodeLayout) MachineAt(rva uint32) base.CodeMachine {
	index := sort.Search(len(l.ranges), func(i int) bool { return l.ranges[i].start > rva })
	if index > 0 && rva < l.ranges[index-1].end {
		return l.ranges[index-1].machine
	}
	return l.machine
}

// RuntimeFunctions is the RVA and size of the runtime functions (.pdata)
// for code of machine, given the image's exception directory (nil if it has
// none). A hybrid image has one table per instruction set: the exception
// directory holds the header machine's, ExtraRFETable the other's. An
// ARM64X image loaded into an x64 process has its header rewritten to AMD64
// and the two swapped, so which is which follows the header, not the file.
func (l *CodeLayout) RuntimeFunctions(machine base.CodeMachine, exception *RvaSize) *RvaSize {
	if machine == l.machine {
		return exception
	}
	return l.extraRuntimeFunctions
}

// ReadCodeLayout reads an image's CodeLayout through read, which reads at an
// RVA of the image mapped at imageBase. nil (and no error) when the header
// names no machine this package decodes.
func ReadCodeLayout(imageBase uint64, read func(rva uint64, buf []byte) error) (*CodeLayout, error) {
	page, err := readPeHeaderPageWith(read)
	if err != nil {
		return nil, err
	}
	headers, err := DecodeHeaders(page)
	if err != nil {
		return nil, err
	}
	var machine base.CodeMachine
	switch headers.File.Machine {
	case arch.IMAGE_FILE_MACHINE_I386:
		machine = base.CodeMachineX86
	case arch.IMAGE_FILE_MACHINE_AMD64:
		machine = base.CodeMachineAmd64
	case arch.IMAGE_FILE_MACHINE_ARM64:
		machine = base.CodeMachineArm64
	default:
		return nil, nil
	}
	layout := &CodeLayout{machine: machine}
	field, width := loadConfig32ChpeMetadata, 4
	if headers.IsPe32Plus() {
		field, width = loadConfigChpeMetadata, 8
	}
	config, ok := headers.Directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
	if !ok || config.RVA == 0 {
		return layout, nil
	}
	var size [4]byte
	if err := read(uint64(config.RVA), size[:]); err != nil {
		return nil, err
	}
	if int(binary.LittleEndian.Uint32(size[:])) < field+width {
		return layout, nil
	}
	var pointer [8]byte
	if err := read(uint64(config.RVA)+uint64(field), pointer[:width]); err != nil {
		return nil, err
	}
	metadata := binary.LittleEndian.Uint64(pointer[:])
	if metadata == 0 || metadata < imageBase {
		return layout, nil
	}
	metadataRva := metadata - imageBase
	// A CHPE x86 image's metadata has the map and nothing this reads after
	// it; an ARM64EC image's goes on to its second runtime-function table.
	var header [arm64ecMetadataSize]byte
	headerLen := arm64ecMetadataSize
	if machine == base.CodeMachineX86 {
		headerLen = 12
	}
	if err := read(metadataRva, header[:headerLen]); err != nil {
		return nil, err
	}
	if machine != base.CodeMachineX86 {
		table := base.ReadU32(header[:], arm64ecMetadataExtraRfe)
		size := base.ReadU32(header[:], arm64ecMetadataExtraRfe+4)
		if table != 0 && size != 0 {
			layout.extraRuntimeFunctions = &RvaSize{RVA: table, Size: size}
		}
	}
	mapRva, count := base.ReadU32(header[:], 4), base.ReadU32(header[:], 8)
	if count == 0 || count > maxCodeRanges {
		return layout, nil
	}
	entries := make([]byte, int(count)*8)
	if err := read(uint64(mapRva), entries); err != nil {
		return nil, err
	}
	for at := 0; at+8 <= len(entries); at += 8 {
		offset, length := base.ReadU32(entries, at), base.ReadU32(entries, at+4)
		var start uint32
		var rangeMachine base.CodeMachine
		if machine == base.CodeMachineX86 {
			// Bit 0 marks native code; the rest of the offset is the start.
			start, rangeMachine = offset&^1, base.CodeMachineX86
			if offset&1 != 0 {
				rangeMachine = base.CodeMachineArm64
			}
		} else {
			// The low two bits type the range: ARM64, ARM64EC, or AMD64.
			switch offset & 3 {
			case 0, 1:
				rangeMachine = base.CodeMachineArm64
			case 2:
				rangeMachine = base.CodeMachineAmd64
			default:
				continue
			}
			start = offset &^ 3
		}
		layout.ranges = append(layout.ranges, codeRange{start, saturatingAdd32(start, length), rangeMachine})
	}
	sort.Slice(layout.ranges, func(i, j int) bool { return layout.ranges[i].start < layout.ranges[j].start })
	return layout, nil
}

// ReadPeImage opens a module image in guest memory: the headers are read
// now, the rest on demand through read, which reads len(buf) bytes at a
// virtual address of the module's address space.
func ReadPeImage(baseAddress base.VirtAddr, read func(address base.VirtAddr, buf []byte) error) (*PeImage, error) {
	page, err := readPeHeaderPageWith(func(rva uint64, buf []byte) error {
		return read(baseAddress+base.VirtAddr(rva), buf)
	})
	if err != nil {
		return nil, err
	}
	headers, err := DecodeHeaders(page)
	if err != nil {
		return nil, err
	}
	return &PeImage{
		size: int(headers.Optional.SizeOfImage),
		lazy: &lazyImage{
			headers: page,
			read: func(rva int, buf []byte) error {
				return read(baseAddress+base.VirtAddr(rva), buf)
			},
			blocks: make(map[int][]byte),
		},
	}, nil
}

// OpenPeImage is ReadPeImage over memory, a guest memory reader (a dump's
// virtual memory): the module mapped at baseAddress.
func OpenPeImage(memory base.MemoryReader, baseAddress base.VirtAddr) (*PeImage, error) {
	return ReadPeImage(baseAddress, memory.ReadVirtual)
}

// ReadImageBytes is length bytes at rva of image, or an error naming what
// was being read there.
func ReadImageBytes(image *PeImage, rva uint32, length int, what string) ([]byte, error) {
	start := int(rva)
	if length < 0 || start+length < start || start+length > image.size {
		return nil, base.DebugInfo(fmt.Sprintf(
			"%s at RVA %#x (%#x bytes) lies outside SizeOfImage", what, rva, length))
	}
	bytes, ok := image.Read(start, length)
	if !ok {
		return nil, base.DebugInfo(fmt.Sprintf(
			"%s at RVA %#x (%#x bytes) is not resident", what, rva, length))
	}
	return bytes, nil
}

// ReadImageCString is the NUL-terminated string at rva of image, up to 4096
// bytes, shown lossily when not UTF-8. It is read in pieces that stop at
// each block end, so a string that ends just before a paged-out block still
// reads.
func ReadImageCString(image *PeImage, rva uint32, what string) (string, error) {
	const chunk = 128
	const maxLength = 4096
	var out []byte
	at := int(rva)
	for len(out) < maxLength {
		length := min(chunk, imageBlock-at%imageBlock, maxLength-len(out), max(image.size-at, 0))
		if length == 0 {
			break
		}
		piece, ok := image.Read(at, length)
		if !ok {
			return "", base.DebugInfo(fmt.Sprintf("%s at RVA %#x is not resident", what, rva))
		}
		if end := bytes.IndexByte(piece, 0); end >= 0 {
			out = append(out, piece[:end]...)
			return strings.ToValidUTF8(string(out), string(utf8.RuneError)), nil
		}
		out = append(out, piece...)
		at += length
	}
	return "", base.DebugInfo(fmt.Sprintf(
		"%s at RVA %#x is unterminated or longer than %d bytes", what, rva, maxLength))
}

// SectionNameAt is the name of the PE section containing address within the
// image loaded at baseAddress (e.g. .text), or ok=false if address isn't in
// a section or baseAddress isn't a readable PE. Reads only the header page.
func SectionNameAt(memory base.MemoryReader, baseAddress, address base.VirtAddr) (string, bool) {
	if address < baseAddress || uint64(address-baseAddress) > 0xffff_ffff {
		return "", false
	}
	rva := uint32(address - baseAddress)
	page, err := ReadPeHeaderPage(baseAddress, memory)
	if err != nil {
		return "", false
	}
	headers, err := DecodeHeaders(page)
	if err != nil {
		return "", false
	}
	for _, section := range headers.Sections {
		va := section.VirtualAddress
		size := max(section.VirtualSize, section.SizeOfRawData)
		if rva >= va && rva < saturatingAdd32(va, size) {
			// pelite's name() fails on a name that is not UTF-8.
			if !utf8.ValidString(section.rawName) {
				return "", false
			}
			return section.rawName, true
		}
	}
	return "", false
}

// RvaRange is a half-open [Start, End) RVA range.
type RvaRange struct {
	Start uint32
	End   uint32
}

// ExecutableRanges is the [start, end) RVAs of the executable sections the
// headers list, clipped to the image's SizeOfImage; a section with nothing
// in the image is left out.
func ExecutableRanges(headers *PeHeaders) []RvaRange {
	size := headers.Optional.SizeOfImage
	var ranges []RvaRange
	for _, section := range headers.Sections {
		if section.Characteristics&IMAGE_SCN_MEM_EXECUTE == 0 {
			continue
		}
		start := section.VirtualAddress
		end := min(saturatingAdd32(start, max(section.VirtualSize, section.SizeOfRawData)), size)
		if start < end {
			ranges = append(ranges, RvaRange{start, end})
		}
	}
	return ranges
}

// HeadersMatchRelocated reports whether disk is the file mapped was loaded
// from: the headers agree except in OptionalHeader.ImageBase, which the
// loader rewrites to the address it relocated the image to.
func HeadersMatchRelocated(disk, mapped []byte) bool {
	if len(disk) != len(mapped) {
		return false
	}
	start, end, ok := imageBaseField(disk)
	if !ok {
		return false
	}
	return bytes.Equal(disk[:start], mapped[:start]) && bytes.Equal(disk[end:], mapped[end:])
}

// imageBaseField is where OptionalHeader.ImageBase lies in headers: eight
// bytes in a PE32+ header, four in a PE32 one.
func imageBaseField(headers []byte) (start, end int, ok bool) {
	lfanew, ok := base.GetU32(headers, 0x3c)
	if !ok {
		return 0, 0, false
	}
	optional := int(lfanew) + 24
	magic, ok := base.GetU16(headers, optional)
	if !ok {
		return 0, 0, false
	}
	switch magic {
	case IMAGE_NT_OPTIONAL_HDR64_MAGIC:
		start, end = optional+24, optional+32
	case IMAGE_NT_OPTIONAL_HDR32_MAGIC:
		start, end = optional+28, optional+32
	default:
		return 0, 0, false
	}
	return start, end, end <= len(headers)
}

const (
	// IMAGE_REL_BASED_HIGHLOW is a 32-bit address.
	IMAGE_REL_BASED_HIGHLOW uint16 = 3
	// IMAGE_REL_BASED_DIR64 is a 64-bit address.
	IMAGE_REL_BASED_DIR64 uint16 = 10
)

// ApplyBaseRelocations applies relocations, an image's base relocation
// directory, to window, the image's bytes at rva, for the image loaded delta
// (wrapping) above its preferred base. An address not wholly inside the
// window is left as it is; a caller that needs one across the window's edge
// widens the window.
func ApplyBaseRelocations(relocations []byte, delta uint64, rva uint32, window []byte) {
	start := uint64(rva)
	end := start + uint64(len(window))
	cursor := 0
	for {
		page, ok := base.GetU32(relocations, cursor)
		if !ok {
			break
		}
		blockSize32, ok := base.GetU32(relocations, cursor+4)
		if !ok {
			break
		}
		blockSize := int(blockSize32)
		if blockSize < 8 || blockSize > len(relocations)-cursor {
			break
		}
		// A block's entries are offsets into its page, and an address at the
		// page's last offset runs on past the page.
		pageRva := uint64(page)
		if pageRva < end && pageRva+base.PageSize+8 > start {
			entries := relocations[cursor+8 : cursor+blockSize]
			for i := 0; i+2 <= len(entries); i += 2 {
				entry := binary.LittleEndian.Uint16(entries[i:])
				var width uint64
				switch entry >> 12 {
				case IMAGE_REL_BASED_DIR64:
					width = 8
				case IMAGE_REL_BASED_HIGHLOW:
					width = 4
				default:
					continue
				}
				at := pageRva + uint64(entry&0xfff)
				if at < start || at+width > end {
					continue
				}
				field := window[at-start : at-start+width]
				if width == 8 {
					binary.LittleEndian.PutUint64(field, binary.LittleEndian.Uint64(field)+delta)
				} else {
					binary.LittleEndian.PutUint32(field, binary.LittleEndian.Uint32(field)+uint32(delta))
				}
			}
		}
		cursor += blockSize
	}
}

// ReadPeImageFromFile builds a complete (hole-free) PeImage from an on-disk
// PE file by mapping its raw sections to their RVAs: the same layout
// ReadPeImage produces from guest memory, but sourced from the full file.
// Used to recover read-only data (e.g. unwind tables) when the in-memory
// image has paged-out holes.
func ReadPeImageFromFile(path string) (*PeImage, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, base.IoError(err)
	}
	return PeImageFromFileBytes(data)
}

// PeImageFromFileBytes is ReadPeImageFromFile over the file's bytes.
func PeImageFromFileBytes(data []byte) (*PeImage, error) {
	headers, err := DecodeHeaders(data)
	if err != nil {
		return nil, err
	}
	total := int(headers.Optional.SizeOfImage)
	image := make([]byte, total)
	headersSize := min(int(headers.Optional.SizeOfHeaders), total, len(data))
	copy(image, data[:headersSize])
	for _, section := range headers.Sections {
		va := int(section.VirtualAddress)
		raw := int(section.PointerToRawData)
		rawSize := int(section.SizeOfRawData)
		if rawSize == 0 || va+rawSize > total || raw+rawSize > len(data) {
			continue
		}
		copy(image[va:va+rawSize], data[raw:raw+rawSize])
	}
	return CompleteImage(image), nil
}

// ImageFileName is the file name of an image that no loader names: the stem
// of its CodeView PDB, with .dll or .exe as its header's Characteristics
// say. A renamed copy of the file keeps its build's PDB name, so the copy
// and the image mapped in memory are cached under the same name.
func ImageFileName(pdbPath string, characteristics uint16) string {
	file := pdbPath
	if i := strings.LastIndexAny(file, `\/`); i >= 0 {
		file = file[i+1:]
	}
	stem := file
	if i := strings.LastIndexByte(file, '.'); i >= 0 {
		stem = file[:i]
	}
	extension := "exe"
	if characteristics&IMAGE_FILE_DLL != 0 {
		extension = "dll"
	}
	return stem + "." + extension
}

// ImageFileIdentity is the symbol-store identity of the PE file data read
// from path: the name it is cached under (ImageFileName, or the file's own
// name when it has no CodeView record), its TimeDateStamp, and its
// SizeOfImage.
func ImageFileIdentity(path string, data []byte) (name string, timeDateStamp, sizeOfImage uint32, err error) {
	headers, err := DecodeHeaders(data)
	if err != nil {
		return "", 0, 0, err
	}
	pdb := ""
	if image, err := PeImageFromFileBytes(data); err == nil {
		if records, err := DebugDirectory(image, headers); err == nil {
			for _, record := range records {
				if record.CodeView != nil && record.CodeView.Value != nil {
					pdb = record.CodeView.Value.Path
					break
				}
			}
		}
	}
	if pdb != "" {
		name = ImageFileName(pdb, headers.File.Characteristics)
	} else {
		name = filepath.Base(path)
		if path == "" || name == "." || name == ".." || name == string(filepath.Separator) {
			return "", 0, 0, base.InvalidArgument(fmt.Sprintf("%s names no file", path))
		}
	}
	return name, headers.File.TimeDateStamp, headers.Optional.SizeOfImage, nil
}

// CodeView is the image's first decodable CodeView debug record: the PDB
// identity a symbol server lookup needs. An error says why there is none.
// (A Go convenience over DebugDirectory.)
func (p *PeImage) CodeView() (*CodeView, error) {
	headers, err := p.DecodeHeaders()
	if err != nil {
		return nil, err
	}
	records, err := DebugDirectory(p, headers)
	if err != nil {
		return nil, err
	}
	var why error = base.DebugInfo("the image has no CodeView debug record")
	for _, record := range records {
		if record.CodeView == nil {
			continue
		}
		if record.CodeView.Value != nil {
			cv := *record.CodeView.Value
			return &cv, nil
		}
		why = base.DebugInfo(*record.CodeView.Error)
	}
	return nil, why
}

func saturatingAdd32(a, b uint32) uint32 {
	if sum := a + b; sum >= a {
		return sum
	}
	return ^uint32(0)
}

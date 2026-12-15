package pe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/jc-lab/go-minidump-parser/base"
)

// imageMemory is memory holding one image at base; reads outside it fail
// like an unmapped page. Counts the bytes handed out.
type imageMemory struct {
	base  uint64
	bytes []byte
	read  atomic.Int64
	// readable: bytes past this offset read as unmapped.
	readable atomic.Int64
}

func newImageMemory(baseAddress uint64, bytes []byte) *imageMemory {
	m := &imageMemory{base: baseAddress, bytes: bytes}
	m.readable.Store(int64(len(bytes)))
	return m
}

func (m *imageMemory) bytesRead() int { return int(m.read.Load()) }

func (m *imageMemory) ReadVirtual(address base.VirtAddr, buf []byte) error {
	if uint64(address) < m.base {
		return base.BadVirtualAddress(uint64(address))
	}
	start := uint64(address) - m.base
	if start+uint64(len(buf)) > uint64(m.readable.Load()) {
		return base.BadVirtualAddress(uint64(address))
	}
	copy(buf, m.bytes[start:start+uint64(len(buf))])
	m.read.Add(int64(len(buf)))
	return nil
}

func openImage(t *testing.T, memory *imageMemory) *PeImage {
	t.Helper()
	image, err := OpenPeImage(memory, base.VirtAddr(memory.base))
	if err != nil {
		t.Fatal(err)
	}
	return image
}

func put(image []byte, at int, bytes []byte) { copy(image[at:at+len(bytes)], bytes) }

func le16(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
func le64(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

func fill(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }

// syntheticImage is a PE32+ image with .text at 0x1000 and .rdata at
// 0x2000, each one page, filled with distinct bytes.
func syntheticImage() []byte { return syntheticImageWithPeAt(0x80) }

func syntheticImageWithPeAt(pe int) []byte {
	image := make([]byte, 0x3000)
	put(image, 0, []byte("MZ"))
	put(image, 0x3c, le32(uint32(pe)))
	put(image, pe, []byte("PE\x00\x00"))
	put(image, pe+4, le16(0x8664))
	put(image, pe+6, le16(2))
	put(image, pe+20, le16(240))
	opt := pe + 24
	put(image, opt, le16(0x20b))
	put(image, opt+32, le32(0x1000))
	put(image, opt+36, le32(0x200))
	put(image, opt+56, le32(0x3000))
	put(image, opt+60, le32(0x1000))
	put(image, opt+108, le32(16))
	sections := opt + 240
	for index, section := range []struct {
		name string
		va   uint32
		fill byte
	}{
		{".text\x00\x00\x00", 0x1000, 0xcc},
		{".rdata\x00\x00", 0x2000, 0xdd},
	} {
		header := sections + 40*index
		put(image, header, []byte(section.name))
		put(image, header+8, le32(0x1000))
		put(image, header+12, le32(section.va))
		put(image, header+16, le32(0x1000))
		put(image, header+20, le32(section.va))
		put(image, int(section.va), fill(0x1000, section.fill))
	}
	return image
}

// hybridImage is syntheticImage as a hybrid image of machine loaded at
// imageBase: a load config in .rdata whose CHPEMetadataPointer (relocated,
// as in memory) leads to a code map of ranges (StartOffset, Length).
func hybridImage(machine uint16, imageBase uint64, ranges [][2]uint32) []byte {
	image := syntheticImage()
	pe, config, metadata, codeMap := 0x80, 0x2000, 0x2100, 0x2200
	put(image, pe+4, le16(machine))
	directory := pe + 24 + 112 + 10*8
	put(image, directory, le32(uint32(config)))
	put(image, directory+4, le32(0x140))
	put(image, config, make([]byte, 0x140))
	put(image, config, le32(0x140))
	put(image, config+0xc8, le64(imageBase+uint64(metadata)))
	put(image, metadata, make([]byte, 12))
	put(image, metadata, le32(1))
	put(image, metadata+4, le32(uint32(codeMap)))
	put(image, metadata+8, le32(uint32(len(ranges))))
	for index, r := range ranges {
		entry := codeMap + 8*index
		put(image, entry, le32(r[0]))
		put(image, entry+4, le32(r[1]))
	}
	return image
}

// chpeX86Image is a PE32 x86 image at imageBase whose CHPE map marks
// 0x1000..0x1100 native and 0x1100..0x1200 x86. The 32-bit optional header
// keeps its data directories at +96 and the load config's
// CHPEMetadataPointer at 0x7c.
func chpeX86Image(imageBase uint32) []byte {
	image := make([]byte, 0x3000)
	pe := 0x80
	put(image, 0, []byte("MZ"))
	put(image, 0x3c, le32(uint32(pe)))
	put(image, pe, []byte("PE\x00\x00"))
	put(image, pe+4, le16(0x14c))
	put(image, pe+6, le16(1))
	put(image, pe+20, le16(224))
	opt := pe + 24
	put(image, opt, le16(0x10b))
	put(image, opt+28, le32(imageBase))
	put(image, opt+32, le32(0x1000))
	put(image, opt+36, le32(0x200))
	put(image, opt+56, le32(0x3000))
	put(image, opt+60, le32(0x1000))
	put(image, opt+92, le32(16))
	put(image, opt+96+10*8, le32(0x2000))
	put(image, opt+96+10*8+4, le32(0x80))
	section := opt + 224
	put(image, section, []byte(".text\x00\x00\x00"))
	put(image, section+8, le32(0x2000))
	put(image, section+12, le32(0x1000))
	put(image, section+16, le32(0x2000))
	put(image, section+20, le32(0x1000))
	put(image, 0x2000, le32(0x80))
	put(image, 0x2000+0x7c, le32(imageBase+0x2100))
	put(image, 0x2104, le32(0x2200))
	put(image, 0x2108, le32(2))
	put(image, 0x2200, le32(0x1000|1))
	put(image, 0x2204, le32(0x100))
	put(image, 0x2208, le32(0x1100))
	put(image, 0x220c, le32(0x100))
	return image
}

func layoutOf(t *testing.T, image []byte, imageBase uint64) *CodeLayout {
	t.Helper()
	layout, err := ReadCodeLayout(imageBase, func(rva uint64, buf []byte) error {
		copy(buf, image[rva:rva+uint64(len(buf))])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if layout == nil {
		t.Fatal("no code layout")
	}
	return layout
}

// A hybrid image keeps each instruction set's runtime functions in its own
// table: the exception directory is the header machine's and ExtraRFETable
// the other's. An ARM64X image loaded into an x64 process has its header
// rewritten to AMD64 and the two swapped; reading the file's assignment
// there sends every lookup to the wrong format.
func TestAHybridImageNamesEachMachinesRuntimeFunctionsByItsHeader(t *testing.T) {
	const imageBase uint64 = 0x7ff6_0000_0000
	exception, extra := RvaSize{0x2800, 0x60}, RvaSize{0x2900, 0x30}
	for _, c := range []struct {
		header     uint16
		own, other base.CodeMachine
	}{
		{0xaa64, base.CodeMachineArm64, base.CodeMachineAmd64},
		{0x8664, base.CodeMachineAmd64, base.CodeMachineArm64},
	} {
		image := hybridImage(c.header, imageBase, [][2]uint32{{0x1000 | 2, 0x100}})
		put(image, 0x2140, le32(extra.RVA))
		put(image, 0x2144, le32(extra.Size))
		layout := layoutOf(t, image, imageBase)
		if got := layout.RuntimeFunctions(c.own, &exception); got == nil || *got != exception {
			t.Errorf("header %#x: own machine's table = %v, want %v", c.header, got, exception)
		}
		if got := layout.RuntimeFunctions(c.other, &exception); got == nil || *got != extra {
			t.Errorf("header %#x: other machine's table = %v, want %v", c.header, got, extra)
		}
	}
}

// An ARM64EC image says AMD64 in its header while most of its code is
// ARM64; its code map types each range (ARM64, ARM64EC, AMD64), and only an
// AMD64 range is x64 code.
func TestAHybridImageCodeMapDecidesEachRange(t *testing.T) {
	const imageBase uint64 = 0x7ff6_0000_0000
	check := func(layout *CodeLayout, rva uint32, want base.CodeMachine) {
		t.Helper()
		if got := layout.MachineAt(rva); got != want {
			t.Errorf("MachineAt(%#x) = %v, want %v", rva, got, want)
		}
	}
	image := hybridImage(0x8664, imageBase, [][2]uint32{{0x1000 | 1, 0x800}, {0x1800 | 2, 0x800}})
	layout := layoutOf(t, image, imageBase)
	check(layout, 0x1000, base.CodeMachineArm64)
	check(layout, 0x17fc, base.CodeMachineArm64)
	check(layout, 0x1800, base.CodeMachineAmd64)
	// Outside the map, the header's machine.
	check(layout, 0x2400, base.CodeMachineAmd64)

	arm64x := hybridImage(0xaa64, imageBase, [][2]uint32{{0x1000 | 2, 0x100}})
	layout = layoutOf(t, arm64x, imageBase)
	check(layout, 0x1080, base.CodeMachineAmd64)
	check(layout, 0x1100, base.CodeMachineArm64)

	// A CHPE x86 image: bit 0 of an entry marks native ARM64 code.
	layout = layoutOf(t, chpeX86Image(0x70_0000), 0x70_0000)
	check(layout, 0x1080, base.CodeMachineArm64)
	check(layout, 0x1180, base.CodeMachineX86)
	check(layout, 0x2400, base.CodeMachineX86)

	// No metadata: the header decides everywhere.
	plain := syntheticImage()
	put(plain, 0x84, le16(0xaa64))
	check(layoutOf(t, plain, imageBase), 0x1000, base.CodeMachineArm64)
}

// An image file reads as the loader maps it away from its preferred base:
// every address its relocation directory names moves with the image, one
// cut by the read's start too, and its header's ImageBase says where it was
// loaded. A section reads to its aligned end. The import address table and
// a guard dispatch pointer, which the loader fills, and a writable section,
// which the process changes, are not read from the file.
func TestAnImageFileReadsRelocatedToWhereItWasLoaded(t *testing.T) {
	const preferred uint64 = 0x1_4000_0000
	const loadBase uint64 = 0x7ff6_1230_0000
	optional, directories, text, rdata := 0x98, 0x108, 0x188, 0x1b0
	image := syntheticImage()
	put(image, optional+24, le64(preferred))
	put(image, text+8, le32(0xe00))
	put(image, text+16, le32(0xe00))
	put(image, 0x1010, le64(preferred+0x1234))
	put(image, 0x1020, le64(preferred+0x5678))
	// A load config whose GuardCFDispatchFunctionPointer is at 0x1900.
	put(image, 0x1400, le32(0x80))
	put(image, 0x1478, le64(preferred+0x1900))
	// One block for the .text page, at the start of .rdata.
	put(image, 0x2000, append(le32(0x1000), le32(12)...))
	put(image, 0x2008, le16(0xa010))
	put(image, 0x200a, le16(0xa020))
	directory := func(index int) int { return directories + 8*index }
	put(image, directory(5), append(le32(0x2000), le32(12)...))
	put(image, directory(12), append(le32(0x1800), le32(0x10)...))
	put(image, directory(10), append(le32(0x1400), le32(0x80)...))
	put(image, rdata+36, le32(0xc000_0040))
	file := CompleteImage(image)
	read := func(loadBase uint64, rva, length int) []byte {
		buf := make([]byte, length)
		return buf[:file.ReadLoaded(loadBase, rva, buf)]
	}
	expect := func(got, want []byte) {
		t.Helper()
		if !bytes.Equal(got, want) {
			t.Errorf("read % x, want % x", got, want)
		}
	}

	code := read(loadBase, 0x1010, 0x18)
	if len(code) != 0x18 {
		t.Fatalf("read %#x bytes of code, want 0x18", len(code))
	}
	expect(code[:8], le64(loadBase+0x1234))
	expect(code[8:0x10], fill(8, 0xcc))
	expect(code[0x10:], le64(loadBase+0x5678))
	expect(read(loadBase, 0x1014, 4), le64(loadBase + 0x1234)[4:])
	expect(read(preferred, 0x1010, 8), le64(preferred+0x1234))
	expect(read(loadBase, optional+24, 8), le64(loadBase))
	// The read stops at the import address table, the guard pointer, and
	// the writable .rdata.
	expect(read(loadBase, 0x17f8, 0x20), fill(8, 0xcc))
	if got := read(loadBase, 0x1800, 8); len(got) != 0 {
		t.Errorf("read % x from the import address table", got)
	}
	expect(read(loadBase, 0x18f8, 0x20), fill(8, 0xcc))
	expect(read(loadBase, 0x1908, 8), fill(8, 0xcc))
	expect(read(loadBase, 0x1ff8, 0x10), fill(8, 0xcc))

	// A 32-bit image's addresses move by the delta's low half.
	relocations := append(append(le32(0x1000), le32(10)...), le16(0x3004)...)
	window := make([]byte, 8)
	put(window, 4, le32(0x0040_1000))
	ApplyBaseRelocations(relocations, 0x10_0000, 0x1000, window)
	expect(window[4:], le32(0x0050_1000))
}

// Opening an image costs the header probe; a lookup fetches the one block
// it lands in, and a second lookup in that block costs nothing.
func TestLazyImageFetchesBlocksOnFirstUse(t *testing.T) {
	memory := newImageMemory(0x10_0000, syntheticImage())
	image := openImage(t, memory)
	if image.IsComplete() {
		t.Error("an image read from memory is complete")
	}
	if got := memory.bytesRead(); got != peHeaderProbe {
		t.Errorf("opening read %#x bytes, want %#x", got, peHeaderProbe)
	}

	got, ok := image.Read(0x2200, 0x100)
	if !ok || !bytes.Equal(got, fill(0x100, 0xdd)) {
		t.Errorf("Read(0x2200, 0x100) = % x, %t", got, ok)
	}
	if got := memory.bytesRead(); got != peHeaderProbe+imageBlock {
		t.Errorf("read %#x bytes, want %#x", got, peHeaderProbe+imageBlock)
	}
	got, ok = image.Read(0x2300, 0x10)
	if !ok || !bytes.Equal(got, fill(0x10, 0xdd)) {
		t.Errorf("Read(0x2300, 0x10) = % x, %t", got, ok)
	}
	if got := memory.bytesRead(); got != peHeaderProbe+imageBlock {
		t.Errorf("read %#x bytes, want %#x", got, peHeaderProbe+imageBlock)
	}

	// A range spanning two blocks is stitched from both: the header page's
	// tail and the first bytes of .text.
	across, ok := image.Read(2*imageBlock-4, 8)
	if !ok || !bytes.Equal(across[:4], make([]byte, 4)) || !bytes.Equal(across[4:], fill(4, 0xcc)) {
		t.Errorf("Read across blocks = % x, %t", across, ok)
	}
	if _, ok := image.Read(0x2ff0, 0x11); ok {
		t.Error("a read past SizeOfImage succeeded")
	}
}

// A block the target refuses is a hole: the read reports it rather than
// serving zeros, and it is asked for again rather than remembered, so a page
// that is resident by the next lookup is served.
func TestLazyImageReportsUnreadableBlocks(t *testing.T) {
	memory := newImageMemory(0x10_0000, syntheticImage())
	memory.readable.Store(0x2000)
	image := openImage(t, memory)

	if !image.IsPresent(0x1000, 0x10) {
		t.Error(".text is not present")
	}
	if image.IsPresent(0x2000, 4) {
		t.Error("an unreadable block is present")
	}
	if _, ok := image.Read(0x1ff0, 0x20); ok {
		t.Error("a read into an unreadable block succeeded")
	}

	memory.readable.Store(0x3000)
	got, ok := image.Read(0x2000, 4)
	if !ok || !bytes.Equal(got, fill(4, 0xdd)) {
		t.Errorf("Read(0x2000, 4) once resident = % x, %t", got, ok)
	}
}

// A string that ends just before a paged-out block reads, though a
// fixed-size read from its start would run into that block.
func TestAnImageStringEndingBeforeAnUnreadableBlockReads(t *testing.T) {
	data := syntheticImage()
	put(data, 0x1ff0, []byte("Alpha\x00"))
	memory := newImageMemory(0x10_0000, data)
	memory.readable.Store(0x2000)
	image := openImage(t, memory)
	got, err := ReadImageCString(image, 0x1ff0, "name")
	if err != nil || got != "Alpha" {
		t.Errorf("ReadImageCString = %q, %v", got, err)
	}
	// One that runs on into the unreadable block does not.
	if _, err := ReadImageCString(image, 0x1ff8, "name"); err == nil {
		t.Error("a string running into an unreadable block read")
	}
}

// The header probe alone covers a normally linked image; a section table
// that runs past the probe is completed by a second read instead of being
// parsed from zeros.
func TestReadPeHeaderPageExtendsPastProbeOnlyWhenNeeded(t *testing.T) {
	const baseAddress = 0x10_0000
	memory := newImageMemory(baseAddress, syntheticImage())
	header, err := ReadPeHeaderPage(baseAddress, memory)
	if err != nil {
		t.Fatal(err)
	}
	if got := memory.bytesRead(); got != peHeaderProbe {
		t.Errorf("read %#x bytes, want %#x", got, peHeaderProbe)
	}
	if !bytes.Equal(header[:peHeaderProbe], memory.bytes[:peHeaderProbe]) {
		t.Error("the probe differs from memory")
	}

	latePe := peHeaderProbe - 0x40
	memory = newImageMemory(baseAddress, syntheticImageWithPeAt(latePe))
	header, err = ReadPeHeaderPage(baseAddress, memory)
	if err != nil {
		t.Fatal(err)
	}
	tableEnd := latePe + 24 + 240 + 2*40
	if got := memory.bytesRead(); got != tableEnd {
		t.Errorf("read %#x bytes, want %#x", got, tableEnd)
	}
	if !bytes.Equal(header[:tableEnd], memory.bytes[:tableEnd]) {
		t.Error("the headers differ from memory")
	}
	if !bytes.Equal(header[tableEnd:], make([]byte, len(header)-tableEnd)) {
		t.Error("the page past the section table is not zero")
	}
}

// imageWithExports is syntheticImage with an export directory in .rdata:
// ordinal base 5, three functions (a named one, a forwarder, an
// ordinal-only one), and a name table whose second entry points at
// nameIndex.
func imageWithExports(nameIndex uint16) []byte {
	const directory = 0x2000
	image := syntheticImage()
	put(image, directory, make([]byte, 0x3000-directory))
	opt := 0x80 + 24
	put(image, opt+112, le32(directory))
	put(image, opt+116, le32(0x500))
	for _, field := range [][2]uint32{{16, 5}, {20, 3}, {24, 2}, {28, 0x2100}, {32, 0x2200}, {36, 0x2300}} {
		put(image, directory+int(field[0]), le32(field[1]))
	}
	for index, rva := range []uint32{0x1010, 0x2400, 0x1020} {
		put(image, 0x2100+4*index, le32(rva))
	}
	put(image, 0x2200, le32(0x2410))
	put(image, 0x2204, le32(0x2420))
	put(image, 0x2300, le16(0))
	put(image, 0x2302, le16(nameIndex))
	put(image, 0x2400, []byte("OTHER.Func\x00"))
	put(image, 0x2410, []byte("Alpha\x00"))
	put(image, 0x2420, []byte("Forwarded\x00"))
	return image
}

func TestAnImageThatExportsNothingHasNoExports(t *testing.T) {
	image := imageWithExports(1)
	opt := 0x80 + 24
	put(image, opt+112, make([]byte, 8))
	exports, err := ReadPeExports(CompleteImage(image), 0x10_0000)
	if err != nil {
		t.Fatal(err)
	}
	if exports.Directory != nil {
		t.Errorf("directory = %+v, want none", exports.Directory)
	}
	if len(exports.Exports) != 0 {
		t.Errorf("exports = %+v, want none", exports.Exports)
	}
}

func ptr[T any](v T) *T { return &v }

func TestExportsCoverNamedForwardedAndOrdinalOnlyEntries(t *testing.T) {
	const imageBase base.VirtAddr = 0x10_0000
	exports, err := ReadPeExports(CompleteImage(imageWithExports(1)), imageBase)
	if err != nil {
		t.Fatal(err)
	}
	want := []ModuleExportInfo{
		{Name: ptr("Alpha"), Ordinal: 5, RVA: ptr[uint32](0x1010), Address: ptr(imageBase + 0x1010)},
		{Name: ptr("Forwarded"), Ordinal: 6, Forwarder: ptr("OTHER.Func")},
		{Ordinal: 7, RVA: ptr[uint32](0x1020), Address: ptr(imageBase + 0x1020)},
	}
	if !reflect.DeepEqual(exports.Exports, want) {
		t.Errorf("exports = %s, want %s", exportsText(exports.Exports), exportsText(want))
	}
}

func exportsText(exports []ModuleExportInfo) string {
	text := ""
	for _, export := range exports {
		text += "{" + ptrText(export.Name) + " " + ptrText(export.RVA) + " " + ptrText(export.Address) +
			" " + ptrText(export.Forwarder) + "}"
	}
	return text
}

func ptrText[T any](p *T) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprint(*p)
}

func TestExportNamePastTheFunctionTableIsAnError(t *testing.T) {
	image := CompleteImage(imageWithExports(3))
	if _, err := ReadPeExports(image, 0x10_0000); err == nil {
		t.Error("an export name past the function table read")
	}
}

// ExportAt (a Go addition) labels an RVA by the nearest export at or below
// it, skipping forwarders.
func TestExportAtLabelsAnRvaByTheExportBelowIt(t *testing.T) {
	exports, err := ReadPeExports(CompleteImage(imageWithExports(1)), 0x10_0000)
	if err != nil {
		t.Fatal(err)
	}
	export, offset, ok := exports.ExportAt(0x1018)
	if !ok || export.Name == nil || *export.Name != "Alpha" || offset != 8 {
		t.Errorf("ExportAt(0x1018) = %+v, %#x, %t", export, offset, ok)
	}
	export, offset, ok = exports.ExportAt(0x1024)
	if !ok || export.Ordinal != 7 || offset != 4 {
		t.Errorf("ExportAt(0x1024) = %+v, %#x, %t", export, offset, ok)
	}
	if _, _, ok := exports.ExportAt(0x100f); ok {
		t.Error("an RVA below every export has one")
	}
}

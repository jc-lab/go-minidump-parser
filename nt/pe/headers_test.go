package pe

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/jc-lab/go-minidump-parser/base"
)

func TestSectionFlagsDecodeAlignmentAndAccessLikeWindbg(t *testing.T) {
	// ntoskrnl's .text and INIT, read live on build 26200.
	for _, c := range []struct {
		value uint32
		want  []string
	}{
		{0x6800_0020, []string{"Code", "Not Paged", "(no align specified)", "Execute Read"}},
		{0x6200_0020, []string{"Code", "Discardable", "(no align specified)", "Execute Read"}},
		{0xc000_0040, []string{"Initialized Data", "(no align specified)", "Read Write"}},
		{0x4030_0040, []string{"Initialized Data", "(4 byte align)", "Read Only"}},
		{0x0000_4000, []string{"unknown bits 0x4000", "(no align specified)", "No access"}},
	} {
		if got := SectionCharacteristics(c.value); !reflect.DeepEqual(got, c.want) {
			t.Errorf("SectionCharacteristics(%#x) = %q, want %q", c.value, got, c.want)
		}
	}
}

// secondName: bytes past this RVA of imageWithImports do not read.
const secondName = 0x1800

// imageWithImports is a PE32 or PE32+ image importing two names and one
// ordinal from hal.dll, whose IAT holds bound addresses as a loaded image's
// does. The second name sits in the last block, at secondName.
func imageWithImports(wide bool) []byte {
	image := make([]byte, 0x2000)
	pe := 0x80
	put(image, 0, []byte("MZ"))
	put(image, 0x3c, le32(uint32(pe)))
	put(image, pe, []byte("PE\x00\x00"))
	machine, magic, optionalSize := uint16(0x14c), uint16(0x10b), uint16(224)
	count, directories := 92, 96
	if wide {
		machine, magic, optionalSize = 0x8664, 0x20b, 240
		count, directories = 108, 112
	}
	put(image, pe+4, le16(machine))
	put(image, pe+6, le16(1))
	put(image, pe+20, le16(optionalSize))
	opt := pe + 24
	put(image, opt, le16(magic))
	put(image, opt+32, le32(0x1000))
	put(image, opt+36, le32(0x200))
	put(image, opt+56, le32(0x2000))
	put(image, opt+60, le32(0x1000))
	put(image, opt+count, le32(16))
	importDirectory := opt + directories + 8
	put(image, importDirectory, le32(0x1000))
	put(image, importDirectory+4, le32(40))
	section := opt + int(optionalSize)
	put(image, section, []byte(".rdata\x00\x00"))
	put(image, section+8, le32(0x1000))
	put(image, section+12, le32(0x1000))
	// Descriptor, then a null one.
	put(image, 0x1000, le32(0x1100))
	put(image, 0x1000+12, le32(0x1300))
	put(image, 0x1000+16, le32(0x1200))
	put(image, 0x1300, []byte("hal.dll\x00"))
	put(image, 0x1400, le16(7))
	put(image, 0x1402, []byte("HalGetBusData\x00"))
	put(image, secondName, le16(9))
	put(image, secondName+2, []byte("HalSetBusData\x00"))
	width := 4
	ordinal := uint64(1)<<31 | 12
	if wide {
		width = 8
		ordinal = uint64(1)<<63 | 12
	}
	for index, name := range []uint64{0x1400, secondName, ordinal} {
		put(image, 0x1100+index*width, le64(name)[:width])
		put(image, 0x1200+index*width, le64(bound(wide, index))[:width])
	}
	return image
}

// bound is what the loader bound in IAT slot index of imageWithImports: a
// kernel address, whose top bit is the name table's ordinal flag.
func bound(wide bool, index int) uint64 {
	address := uint64(0x8001_1000)
	if wide {
		address = 0xffff_f801_0000_1000
	}
	return address + 0x100*uint64(index)
}

// lazyImage is bytes as a lazily read image whose bytes from readable on do
// not read, like a paged-out page.
func lazyTestImage(t *testing.T, bytes []byte, readable int) *PeImage {
	t.Helper()
	image, err := ReadPeImage(0, func(address base.VirtAddr, buf []byte) error {
		start := int(address)
		if start+len(buf) > readable {
			return base.BadVirtualAddress(uint64(address))
		}
		copy(buf, bytes[start:start+len(buf)])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return image
}

func importsOf(t *testing.T, image *PeImage) []ImportDescriptor {
	t.Helper()
	headers, err := DecodeHeaders(image.Headers())
	if err != nil {
		t.Fatal(err)
	}
	descriptors, err := Imports(image, headers)
	if err != nil {
		t.Fatal(err)
	}
	return descriptors
}

func entriesText(entries []ImportEntry) string {
	text := ""
	for _, entry := range entries {
		bound := "nil"
		if entry.Bound != nil {
			bound = fmt.Sprintf("%#x", *entry.Bound)
		}
		text += fmt.Sprintf("{%+v %s}", entry.Name, bound)
	}
	return text
}

func TestImportsReadNamesAndOrdinalsFromTheNameTableOfEitherWidth(t *testing.T) {
	for _, wide := range []bool{true, false} {
		descriptors := importsOf(t, CompleteImage(imageWithImports(wide)))
		if len(descriptors) != 1 {
			t.Fatalf("wide=%t: %d descriptors, want 1", wide, len(descriptors))
		}
		if name := descriptors[0].Name; name == nil || *name != "hal.dll" {
			t.Errorf("wide=%t: name %v (%v)", wide, name, descriptors[0].NameError)
		}
		if descriptors[0].Incomplete != nil {
			t.Errorf("wide=%t: incomplete: %s", wide, *descriptors[0].Incomplete)
		}
		want := []ImportEntry{
			{Name: ImportName{Kind: ImportByName, Hint: 7, Name: "HalGetBusData"}, Bound: ptr(bound(wide, 0))},
			{Name: ImportName{Kind: ImportByName, Hint: 9, Name: "HalSetBusData"}, Bound: ptr(bound(wide, 1))},
			{Name: ImportName{Kind: ImportByOrdinal, Ordinal: 12}, Bound: ptr(bound(wide, 2))},
		}
		if !reflect.DeepEqual(descriptors[0].Entries, want) {
			t.Errorf("wide=%t: entries %s, want %s", wide, entriesText(descriptors[0].Entries), entriesText(want))
		}
	}
}

// A name on a page that does not read costs that entry its name, not the
// descriptor or the directory.
func TestAnUnreadableImportNameIsReportedOnItsEntryAlone(t *testing.T) {
	descriptors := importsOf(t, lazyTestImage(t, imageWithImports(true), secondName))
	entries := descriptors[0].Entries
	if name := descriptors[0].Name; name == nil || *name != "hal.dll" {
		t.Errorf("name %v (%v)", name, descriptors[0].NameError)
	}
	if len(entries) != 3 {
		t.Fatalf("%d entries, want 3", len(entries))
	}
	if entries[0].Name.Kind != ImportByName || entries[0].Name.Hint != 7 {
		t.Errorf("entry 0 = %+v", entries[0].Name)
	}
	if entries[1].Name.Kind != ImportUnreadable {
		t.Errorf("entry 1 = %+v", entries[1].Name)
	}
	if entries[1].Bound == nil || *entries[1].Bound != bound(true, 1) {
		t.Errorf("entry 1 bound = %v", entries[1].Bound)
	}
	if entries[2].Name != (ImportName{Kind: ImportByOrdinal, Ordinal: 12}) {
		t.Errorf("entry 2 = %+v", entries[2].Name)
	}
}

// Without an import name table the IAT holds bound addresses, which are not
// decoded as names or ordinals even with the ordinal bit set.
func TestABoundIatWithoutANameTableYieldsAddressesOnly(t *testing.T) {
	for _, wide := range []bool{true, false} {
		bytes := imageWithImports(wide)
		put(bytes, 0x1000, make([]byte, 4))
		descriptors := importsOf(t, CompleteImage(bytes))
		if descriptors[0].Incomplete != nil {
			t.Errorf("wide=%t: incomplete: %s", wide, *descriptors[0].Incomplete)
		}
		var want []ImportEntry
		for index := range 3 {
			want = append(want, ImportEntry{Name: ImportName{Kind: ImportUnnamed}, Bound: ptr(bound(wide, index))})
		}
		if !reflect.DeepEqual(descriptors[0].Entries, want) {
			t.Errorf("wide=%t: entries %s, want %s", wide, entriesText(descriptors[0].Entries), entriesText(want))
		}
	}
}

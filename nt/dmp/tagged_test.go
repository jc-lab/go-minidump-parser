package dmp

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
)

// parseGUID is a GUID's in-memory bytes from its text:
// xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx, with or without braces, and with
// the last hyphen left out as WinDbg's .enumtag prints it. Ported from
// ntoseye's src/nt/target/etw.rs (parse_guid) for these tests.
func parseGUID(text string) ([16]byte, bool) {
	var guid [16]byte
	text = strings.TrimSpace(text)
	text = strings.TrimRight(strings.TrimLeft(text, "{"), "}")
	parts := strings.Split(text, "-")
	var d1, d2, d3, tail string
	switch {
	case len(parts) == 5 && len(parts[3]) == 4 && len(parts[4]) == 12:
		d1, d2, d3, tail = parts[0], parts[1], parts[2], parts[3]+parts[4]
	case len(parts) == 4 && len(parts[3]) == 16:
		d1, d2, d3, tail = parts[0], parts[1], parts[2], parts[3]
	default:
		return guid, false
	}
	if len(d1) != 8 || len(d2) != 4 || len(d3) != 4 {
		return guid, false
	}
	v1, err1 := strconv.ParseUint(d1, 16, 32)
	v2, err2 := strconv.ParseUint(d2, 16, 16)
	v3, err3 := strconv.ParseUint(d3, 16, 16)
	if err1 != nil || err2 != nil || err3 != nil {
		return guid, false
	}
	binary.LittleEndian.PutUint32(guid[0:], uint32(v1))
	binary.LittleEndian.PutUint16(guid[4:], uint16(v2))
	binary.LittleEndian.PutUint16(guid[6:], uint16(v3))
	for i := range 8 {
		if i*2+2 > len(tail) {
			return guid, false
		}
		b, err := strconv.ParseUint(tail[i*2:i*2+2], 16, 8)
		if err != nil {
			return guid, false
		}
		guid[8+i] = byte(b)
	}
	return guid, true
}

func mustParseGUID(t *testing.T, text string) [16]byte {
	t.Helper()
	guid, ok := parseGUID(text)
	if !ok {
		t.Fatalf("parseGUID(%q) failed", text)
	}
	return guid
}

// The compile-time spelling lays a GUID out as the runtime parser does: its
// first three groups little-endian, the rest byte by byte.
func TestATagConstantLiesInMemoryAsTheGuidParserHasIt(t *testing.T) {
	text := "{2B88B710-1c93-4f7c-b06c-655ecc50decc}"
	if parsed, ok := parseGUID(text); !ok || guid(text) != parsed {
		t.Errorf("guid = %x, parseGUID = %x %v", guid(text), parsed, ok)
	}
}

func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func taggedBlock(t *testing.T, tag string, data []byte, postPad int) []byte {
	out := le32(0x20)
	g := mustParseGUID(t, tag)
	out = append(out, g[:]...)
	out = append(out, le32(uint32(len(data)))...)
	out = append(out, le32(0)...)
	out = append(out, le32(uint32(postPad))...)
	out = append(out, data...)
	out = append(out, bytes.Repeat([]byte{0xcc}, postPad)...)
	return out
}

func taggedRegion(blocks ...[]byte) []byte {
	out := []byte("DumpBlob")
	out = append(out, le32(0x10)...)
	out = append(out, le32(0xf000_65f4)...)
	for _, b := range blocks {
		out = append(out, b...)
	}
	return out
}

// Blocks follow one another past their padding, as a minidump aligns them;
// an empty block is kept, and a zero header ends the walk with bytes still
// after it, as WinDbg stops there.
func TestBlocksAreWalkedPastTheirPaddingToTheFirstNonHeader(t *testing.T) {
	bsd := "{f57308df-cc45-4e01-ad76-29a4ebb010ec}"
	crashdmp := "{65755a40-f146-43ea-8c91-36b85728fd35}"
	data := taggedRegion(taggedBlock(t, bsd, []byte{0xc8, 0, 0, 0, 1}, 3), taggedBlock(t, crashdmp, nil, 0))
	data = append(data, make([]byte, 0x20)...)
	data = append(data, taggedBlock(t, bsd, []byte{9}, 0)...)
	blocks := ParseTaggedBlocks(data)
	want := []TaggedBlock{
		{Tag: mustParseGUID(t, bsd), Data: []byte{0xc8, 0, 0, 0, 1}},
		{Tag: mustParseGUID(t, crashdmp), Data: []byte{}},
	}
	if len(blocks) != len(want) {
		t.Fatalf("blocks = %+v", blocks)
	}
	for i := range want {
		if blocks[i].Tag != want[i].Tag || !bytes.Equal(blocks[i].Data, want[i].Data) {
			t.Errorf("block %d = %+v, want %+v", i, blocks[i], want[i])
		}
	}
	if known, ok := FindKnownTag(&blocks[0].Tag); !ok || known.Owner != "nt!PopBlackBoxBsdGuid" {
		t.Errorf("known = %+v %v", known, ok)
	}
}

// A block whose data runs past the region ends the walk there; a file
// without the signature at the offset has no blocks.
func TestATruncatedBlockOrAMissingSignatureYieldsWhatIsWhole(t *testing.T) {
	bsd := "{f57308df-cc45-4e01-ad76-29a4ebb010ec}"
	data := taggedRegion(taggedBlock(t, bsd, []byte{1, 2, 3, 4}, 0))
	data = data[:len(data)-2]
	if blocks := ParseTaggedBlocks(data); len(blocks) != 0 {
		t.Errorf("truncated region has blocks %+v", blocks)
	}
	file := make([]byte, 0x40)
	file = append(file, taggedRegion(taggedBlock(t, bsd, []byte{7}, 0))...)
	if n := len(TaggedBlocksAt(file, 0x40)); n != 1 {
		t.Errorf("blocks at 0x40 = %d", n)
	}
	if blocks := TaggedBlocksAt(file, 0x20); len(blocks) != 0 {
		t.Errorf("blocks at 0x20 = %+v", blocks)
	}
}

func TestTagTextAndFormatGUIDStyles(t *testing.T) {
	block := TaggedBlock{Tag: BsdTag}
	if got := block.TagText(); got != "{f57308df-cc45-4e01-ad76-29a4ebb010ec}" {
		t.Errorf("TagText = %s", got)
	}
	if got := FormatGUID(&BsdTag, GuidBareUpper); got != "F57308DF-CC45-4E01-AD76-29A4EBB010EC" {
		t.Errorf("bare upper = %s", got)
	}
}

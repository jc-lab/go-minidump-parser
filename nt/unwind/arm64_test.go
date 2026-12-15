package unwind

// Ported from the tests of ntoseye's src/nt/unwind/arm64.rs.

import (
	"testing"

	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

func TestLookupArm64RuntimeFunctionDecodesPackedAndXdataLengths(t *testing.T) {
	imageBytes := make([]byte, 0x3100)
	// Full .xdata header: low 18 bits are a 0x80-byte function in 4-byte
	// units.
	put(imageBytes, 0x2000, le32(0x80/4))

	var pdata []byte
	// Packed entry: flag 1 and a 0x40-byte function length.
	pdata = append(pdata, le32(0x1000)...)
	pdata = append(pdata, le32(((0x40/4)<<2)|1)...)
	// Unpacked entry: flag 0 and an RVA to the .xdata header above.
	pdata = append(pdata, le32(0x1100)...)
	pdata = append(pdata, le32(0x2000)...)
	put(imageBytes, 0x3000, pdata)
	image := pe.CompleteImage(imageBytes)
	start, end := 0x3000, 0x3000+len(pdata)

	type span struct {
		begin, end uint32
		ok         bool
	}
	rangeOf := func(rva uint32) span {
		function, lookup := lookupArm64RuntimeFunction(image, start, end, rva)
		if lookup != lookupFound {
			return span{}
		}
		return span{function.Begin, function.End, true}
	}
	for _, c := range []struct {
		rva  uint32
		want span
	}{
		{0x103c, span{0x1000, 0x1040, true}},
		{0x1040, span{}},
		{0x117c, span{0x1100, 0x1180, true}},
		{0x1180, span{}},
	} {
		if got := rangeOf(c.rva); got != c.want {
			t.Errorf("range(%#x) = %+v, want %+v", c.rva, got, c.want)
		}
	}
}

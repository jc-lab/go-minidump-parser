package pe

import (
	"encoding/binary"
	"testing"
)

func TestCodeviewRsdsGuidIsDecodedFromItsMixedEndianFields(t *testing.T) {
	record := []byte("RSDS")
	record = append(record, 0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)
	record = binary.LittleEndian.AppendUint32(record, 3)
	record = append(record, []byte("ntkrnlmp.pdb\x00junk")...)
	got, err := DecodeCodeView(record)
	if err != nil {
		t.Fatal(err)
	}
	want := CodeView{
		Format: CodeViewRSDS,
		GUID:   GUID{Data1: 0x1234_5678, Data2: 0x9abc, Data3: 0xdef0, Data4: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}},
		Age:    3,
		Path:   "ntkrnlmp.pdb",
	}
	if got != want {
		t.Errorf("DecodeCodeView = %+v, want %+v", got, want)
	}
	if _, err := DecodeCodeView([]byte("RSDS\x00\x00")); err == nil {
		t.Error("a truncated RSDS record decoded")
	}
}

func TestSymbolServerKeyIsGuidDigitsThenAge(t *testing.T) {
	cv := CodeView{
		Format: CodeViewRSDS,
		GUID:   GUID{Data1: 0x1234_5678, Data2: 0x9abc, Data3: 0xdef0, Data4: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}},
		Age:    0x1a,
		Path:   `d:\os\obj\ntkrnlmp.pdb`,
	}
	if got := cv.SymbolServerKey(); got != "123456789ABCDEF001020304050607081A" {
		t.Errorf("SymbolServerKey = %s", got)
	}
	if got := cv.PdbName(); got != "ntkrnlmp.pdb" {
		t.Errorf("PdbName = %s", got)
	}
}

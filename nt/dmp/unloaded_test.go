package dmp

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/jc-lab/go-minidump-parser/base"
)

// Not a port (ntoseye has no test of parse_unloaded_drivers, and reads the
// list 8 bytes early): the list as a Windows 11 triage dump holds it, a
// count padded to 8, then DUMP_UNLOADED_DRIVERS64 entries.
func TestTriageUnloadedDriversFollowTheirCount(t *testing.T) {
	type driver struct {
		name       string
		start, end uint64
	}
	want := []driver{
		{"hiber_storpo", 0xfffff802_42d7_0000, 0xfffff802_42d8_6000},
		{"hiber_storah", 0xfffff802_424f_0000, 0xfffff802_4252_e000},
		{"dam.sys", 0xfffff802_4000_0000, 0xfffff802_4001_0000},
	}
	const listOffset = 0x100
	data := make([]byte, 0x400)
	// The count, then a stale entry past it that must not be read.
	binary.LittleEndian.PutUint32(data[listOffset:], uint32(len(want)))
	for i, d := range append(want, driver{"stale.sys", 1, 2}) {
		entry := listOffset + unloadedDriversHeaderSize + i*unloadedDriverEntrySize
		name := utf16.Encode([]rune(d.name))
		binary.LittleEndian.PutUint16(data[entry:], uint16(2*len(name)))
		binary.LittleEndian.PutUint16(data[entry+2:], uint16(2*len(name)))
		binary.LittleEndian.PutUint64(data[entry+8:], 0xffffac84_136a_6360+uint64(i)*0x38)
		for j, unit := range name {
			binary.LittleEndian.PutUint16(data[entry+unloadedDriverOffName+2*j:], unit)
		}
		binary.LittleEndian.PutUint64(data[entry+unloadedDriverOffStart:], d.start)
		binary.LittleEndian.PutUint64(data[entry+unloadedDriverOffEnd:], d.end)
	}
	header := make([]byte, 0x100)
	base.WriteU32(header, triageUnloadedDriversOffset, listOffset)

	got := parseUnloadedDrivers(data, header)
	if len(got) != len(want) {
		t.Fatalf("drivers %+v", got)
	}
	for i, d := range want {
		if got[i] != (UnloadedDriver{Name: d.name, StartAddress: d.start, EndAddress: d.end}) {
			t.Errorf("driver %d = %+v, want %+v", i, got[i], d)
		}
	}

	// A list whose count lies past the file reads as none.
	base.WriteU32(header, triageUnloadedDriversOffset, uint32(len(data)-4))
	if got := parseUnloadedDrivers(data, header); got != nil {
		t.Fatalf("truncated list %+v", got)
	}
}

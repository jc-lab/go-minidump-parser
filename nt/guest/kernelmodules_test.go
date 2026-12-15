package guest

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

// fakeMemory serves reads from sparse pages; anything else faults.
type fakeMemory map[uint64][]byte

func (m fakeMemory) put(address uint64, data []byte) {
	for i, b := range data {
		page := (address + uint64(i)) &^ 0xfff
		if m[page] == nil {
			m[page] = make([]byte, 0x1000)
		}
		m[page][(address+uint64(i))&0xfff] = b
	}
}

func (m fakeMemory) ReadVirtual(address base.VirtAddr, buf []byte) error {
	for i := range buf {
		at := uint64(address) + uint64(i)
		page, ok := m[at&^0xfff]
		if !ok {
			return base.BadVirtualAddress(at)
		}
		buf[i] = page[at&0xfff]
	}
	return nil
}

func utf16le(s string) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}

// putEntry writes a _KLDR_DATA_TABLE_ENTRY prefix at entry, with its names
// stored at names.
func putEntry(m fakeMemory, entry, flink, dllBase uint64, size uint32, full, baseName string, names uint64) {
	record := make([]byte, kldrRecordBytes)
	binary.LittleEndian.PutUint64(record[0:], flink)
	binary.LittleEndian.PutUint64(record[kldrDllBase:], dllBase)
	binary.LittleEndian.PutUint64(record[kldrEntryPoint:], dllBase+0x1000)
	binary.LittleEndian.PutUint32(record[kldrSizeOfImage:], size)
	fullBytes, baseBytes := utf16le(full), utf16le(baseName)
	binary.LittleEndian.PutUint16(record[kldrFullDllName:], uint16(len(fullBytes)))
	binary.LittleEndian.PutUint64(record[kldrFullDllName+8:], names)
	binary.LittleEndian.PutUint16(record[kldrBaseDllName:], uint16(len(baseBytes)))
	binary.LittleEndian.PutUint64(record[kldrBaseDllName+8:], names+0x200)
	m.put(entry, record)
	m.put(names, fullBytes)
	m.put(names+0x200, baseBytes)
}

// minimalImageHeader is a PE32+ header page whose debug directory holds one
// CodeView (RSDS) record.
func minimalImageHeader(timestamp, checksum uint32) []byte {
	page := make([]byte, 0x1000)
	copy(page, "MZ")
	binary.LittleEndian.PutUint32(page[0x3c:], 0x80)
	copy(page[0x80:], "PE\x00\x00")
	file := 0x84
	binary.LittleEndian.PutUint16(page[file:], 0x8664)
	binary.LittleEndian.PutUint32(page[file+4:], timestamp)
	binary.LittleEndian.PutUint16(page[file+16:], 0xf0)
	binary.LittleEndian.PutUint16(page[file+18:], 0x22)
	opt := file + 20
	binary.LittleEndian.PutUint16(page[opt:], 0x20b)
	binary.LittleEndian.PutUint32(page[opt+32:], 0x1000) // SectionAlignment
	binary.LittleEndian.PutUint32(page[opt+36:], 0x200)  // FileAlignment
	binary.LittleEndian.PutUint32(page[opt+56:], 0x1000) // SizeOfImage
	binary.LittleEndian.PutUint32(page[opt+60:], 0x400)  // SizeOfHeaders
	binary.LittleEndian.PutUint32(page[opt+64:], checksum)
	binary.LittleEndian.PutUint32(page[opt+108:], 16) // NumberOfRvaAndSizes
	debugDir := opt + 112 + 6*8
	binary.LittleEndian.PutUint32(page[debugDir:], 0x400)
	binary.LittleEndian.PutUint32(page[debugDir+4:], 28)
	// IMAGE_DEBUG_DIRECTORY at 0x400 -> CodeView at 0x500.
	cv := []byte("RSDS")
	cv = append(cv, 0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 1, 2, 3, 4, 5, 6, 7, 8)
	cv = binary.LittleEndian.AppendUint32(cv, 2)
	cv = append(cv, []byte("mydrv.pdb\x00")...)
	binary.LittleEndian.PutUint32(page[0x400+12:], 2) // IMAGE_DEBUG_TYPE_CODEVIEW
	binary.LittleEndian.PutUint32(page[0x400+16:], uint32(len(cv)))
	binary.LittleEndian.PutUint32(page[0x400+20:], 0x500)
	copy(page[0x500:], cv)
	return page
}

func TestTheKernelModuleListWalksWithoutAPdb(t *testing.T) {
	const head = 0xfffff800_10000000
	const first = 0xffffa000_00001000
	const second = 0xffffa000_00002000
	m := fakeMemory{}
	m.put(head, binary.LittleEndian.AppendUint64(nil, first))
	putEntry(m, first, second, 0xfffff800_20000000, 0x100000,
		`\SystemRoot\system32\ntoskrnl.exe`, "ntoskrnl.exe", 0xffffa000_00010000)
	putEntry(m, second, head, 0xfffff800_30000000, 0x1000,
		`\SystemRoot\System32\drivers\mydrv.sys`, "mydrv.sys", 0xffffa000_00020000)
	m.put(0xfffff800_30000000, minimalImageHeader(0x5f5e0f00, 0xabcd))

	walk := WalkKernelModulesNoPdb(m, head)
	if !walk.Complete || walk.Error != nil {
		t.Fatalf("walk incomplete: %+v", walk)
	}
	if len(walk.Modules) != 2 {
		t.Fatalf("%d modules", len(walk.Modules))
	}
	nt, drv := walk.Modules[0], walk.Modules[1]
	if nt.Name != "ntoskrnl.exe" || nt.ShortName != "nt" || nt.BaseAddress != 0xfffff800_20000000 || nt.Size != 0x100000 {
		t.Errorf("kernel = %+v", nt)
	}
	if nt.CodeView != nil || nt.TimeDateStamp != nil {
		t.Errorf("an unreadable header gave identity: %+v", nt)
	}
	if drv.Name != "mydrv.sys" || drv.Path == nil || *drv.Path != `\SystemRoot\System32\drivers\mydrv.sys` {
		t.Errorf("driver = %+v", drv)
	}
	if drv.TimeDateStamp == nil || *drv.TimeDateStamp != 0x5f5e0f00 || drv.Checksum == nil || *drv.Checksum != 0xabcd {
		t.Errorf("driver identity from its header: %+v", drv)
	}
	if drv.CodeView == nil || drv.CodeView.Format != pe.CodeViewRSDS || drv.CodeView.Path != "mydrv.pdb" || drv.CodeView.Age != 2 {
		t.Fatalf("driver CodeView = %+v", drv.CodeView)
	}
	if got := drv.CodeView.SymbolServerKey(); got != "123456789ABCDEF001020304050607082" {
		t.Errorf("SymbolServerKey = %s", got)
	}
}

func TestAKernelModuleWalkStopsAtACycleOrAFault(t *testing.T) {
	const head = 0xfffff800_10000000
	const entry = 0xffffa000_00001000
	m := fakeMemory{}
	m.put(head, binary.LittleEndian.AppendUint64(nil, entry))
	putEntry(m, entry, entry, 0xfffff800_20000000, 0x1000, `\a.sys`, "a.sys", 0xffffa000_00010000)
	walk := WalkKernelModulesNoPdb(m, head)
	if walk.Complete || walk.Error == nil || len(walk.Modules) != 1 {
		t.Errorf("a cycle: %+v", walk)
	}

	m = fakeMemory{}
	m.put(head, binary.LittleEndian.AppendUint64(nil, entry))
	putEntry(m, entry, 0xffffa000_00099000, 0xfffff800_20000000, 0x1000, `\a.sys`, "a.sys", 0xffffa000_00010000)
	walk = WalkKernelModulesNoPdb(m, head)
	if walk.Complete || walk.Error == nil || len(walk.Modules) != 1 {
		t.Errorf("a fault: %+v", walk)
	}

	walk = WalkKernelModulesNoPdb(fakeMemory{}, head)
	if walk.Complete || walk.Error == nil {
		t.Errorf("an unreadable head: %+v", walk)
	}
}

func TestRecordModuleNamePrefersTheImageFile(t *testing.T) {
	if got := recordModuleName("ntoskrnl.exe", `\SystemRoot\system32\ntkrnlmp.exe`); got != "ntkrnlmp.exe" {
		t.Errorf("got %q", got)
	}
	if got := recordModuleName("kdcom.dll", ""); got != "kdcom.dll" {
		t.Errorf("got %q", got)
	}
	if got := recordModuleName("", ""); got != UnknownModuleName {
		t.Errorf("got %q", got)
	}
}

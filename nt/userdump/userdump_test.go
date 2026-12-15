package userdump

// Synthetic minidumps, laid out as MiniDumpWriteDump lays them out, to
// check the parser's bounds, both memory list encodings, the module and
// thread records, and the refusals. Ported from ntoseye's
// src/nt/userdump/tests.rs.

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

const (
	testAMD64   uint16 = 9
	testARM64   uint16 = 12
	testWin32NT uint32 = 2
)

// builder is a minidump under construction: blobs are appended after the
// header and a directory sized for every stream, and the streams that point
// at them are appended last.
type builder struct {
	data     []byte
	streams  [][3]uint32
	capacity int
}

func newBuilder(capacity int) *builder {
	return &builder{data: make([]byte, 32+capacity*12), capacity: capacity}
}

// blob appends bytes 8-byte aligned, returning their RVA.
func (b *builder) blob(bytes []byte) uint32 {
	for len(b.data)%8 != 0 {
		b.data = append(b.data, 0)
	}
	rva := uint32(len(b.data))
	b.data = append(b.data, bytes...)
	return rva
}

func utf16le(text string) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}

func (b *builder) string(text string) uint32 {
	units := utf16le(text)
	bytes := binary.LittleEndian.AppendUint32(nil, uint32(len(units)))
	bytes = append(bytes, units...)
	bytes = append(bytes, 0, 0)
	return b.blob(bytes)
}

func (b *builder) stream(kind uint32, bytes []byte) {
	rva := b.blob(bytes)
	b.streams = append(b.streams, [3]uint32{kind, uint32(len(bytes)), rva})
}

func (b *builder) systemInfo(architecture uint16, platform uint32) {
	info := make([]byte, 56)
	binary.LittleEndian.PutUint16(info[0:], architecture)
	info[6] = 4
	binary.LittleEndian.PutUint32(info[8:], 10)
	binary.LittleEndian.PutUint32(info[16:], 26100)
	binary.LittleEndian.PutUint32(info[20:], platform)
	b.stream(7, info)
}

func (b *builder) finish(t *testing.T) []byte {
	t.Helper()
	if len(b.streams) > b.capacity {
		t.Fatalf("%d streams, capacity %d", len(b.streams), b.capacity)
	}
	header := b.data[:32]
	copy(header[0:4], "MDMP")
	binary.LittleEndian.PutUint32(header[4:], 0xa793)
	binary.LittleEndian.PutUint32(header[8:], uint32(b.capacity))
	binary.LittleEndian.PutUint32(header[12:], 32)
	for index, s := range b.streams {
		at := 32 + index*12
		binary.LittleEndian.PutUint32(b.data[at:], s[0])
		binary.LittleEndian.PutUint32(b.data[at+4:], s[1])
		binary.LittleEndian.PutUint32(b.data[at+8:], s[2])
	}
	return b.data
}

func open(bytes []byte) (*UserDump, error) {
	return FromBytes(slices.Clone(bytes))
}

func mustOpen(t *testing.T, bytes []byte) *UserDump {
	t.Helper()
	dump, err := open(bytes)
	if err != nil {
		t.Fatal(err)
	}
	return dump
}

func u32s(values ...uint32) []byte {
	var out []byte
	for _, value := range values {
		out = binary.LittleEndian.AppendUint32(out, value)
	}
	return out
}

func u64s(values ...uint64) []byte {
	var out []byte
	for _, value := range values {
		out = binary.LittleEndian.AppendUint64(out, value)
	}
	return out
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

func repeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// amd64Context is an AMD64 CONTEXT with flags, rip, and rsp.
func amd64Context(flags uint32, rip, rsp uint64) []byte {
	context := make([]byte, amd64.ContextSize)
	base.WriteU32(context, amd64.OffsetContextFlags, flags)
	base.WriteU64(context, amd64.OffsetRip, rip)
	base.WriteU64(context, amd64.OffsetRsp, rsp)
	return context
}

// threadRecord is a MINIDUMP_THREAD whose stack is stack at stackStart and
// whose context is at context.
func threadRecord(tid uint32, teb, stackStart uint64, stack, context [2]uint32) []byte {
	return cat(u32s(tid, 0, 0x20, 0), u64s(teb, stackStart), u32s(stack[0], stack[1], context[0], context[1]))
}

func hasNote(info *UserDumpInfo, match func(string) bool) bool {
	return slices.ContainsFunc(info.Notes, match)
}

func noteContains(info *UserDumpInfo, parts ...string) bool {
	return hasNote(info, func(note string) bool {
		for _, part := range parts {
			if !strings.Contains(note, part) {
				return false
			}
		}
		return true
	})
}

// readPageChunks is ntoseye's base::memory::read_page_chunks (not part of
// this module's base package), less its running-target refusal: it reads
// a byte range page by page, preserving holes in valid, and reads on from
// where a minidump's capture resumes within a page.
func readPageChunks(start base.VirtAddr, length int, read func(base.VirtAddr, []byte) error) ([]byte, []bool) {
	data := make([]byte, length)
	valid := make([]bool, length)
	fill := func(from, to int) {
		for i := from; i < to; i++ {
			valid[i] = true
		}
	}
	for offset := 0; offset < length; {
		address := start + base.VirtAddr(offset)
		chunkLen := min(length-offset, int(base.PageSize-uint64(address)%base.PageSize))
		from := 0
		for from < chunkLen {
			err := read(address+base.VirtAddr(from), data[offset+from:offset+chunkLen])
			if err == nil {
				fill(offset+from, offset+chunkLen)
				break
			}
			var e *base.Error
			if !errors.As(err, &e) || e.Kind != base.KindNotCaptured {
				break
			}
			within := func(at uint64) (int, bool) {
				if at < uint64(address) || at-uint64(address) > uint64(chunkLen) {
					return 0, false
				}
				return int(at - uint64(address)), true
			}
			readTo, ok := within(e.Address)
			if !ok {
				readTo = from
			}
			readTo = max(readTo, from)
			fill(offset+from, offset+readTo)
			if e.Resumes == nil {
				break
			}
			next, ok := within(*e.Resumes)
			if !ok || next <= readTo || next >= chunkLen {
				break
			}
			from = next
		}
		offset += chunkLen
	}
	return data, valid
}

func notCaptured(t *testing.T, err error) *base.Error {
	t.Helper()
	var e *base.Error
	if !errors.As(err, &e) || e.Kind != base.KindNotCaptured {
		t.Fatalf("expected a hole, got %v", err)
	}
	return e
}

func TestBothMemoryListsAndThreadStacksServeReadsWithHolesReported(t *testing.T) {
	b := newBuilder(4)
	b.systemInfo(testAMD64, testWin32NT)
	// Memory64List: two ranges stored back to back from BaseRva.
	first := make([]byte, 0x100)
	for i := range first {
		first[i] = byte(i)
	}
	second := repeat(0xbb, 0x80)
	baseRva := b.blob(cat(first, second))
	b.stream(9, cat(u64s(2, uint64(baseRva)), u64s(0x10000, 0x100, 0x10200, 0x80)))
	// MemoryList: overlaps the first range's tail; only the part past it is
	// new, so the Memory64List bytes win where both have one.
	overlapping := b.blob(repeat(0xcc, 0x40))
	b.stream(5, cat(u32s(1), u64s(0x100e0), u32s(0x40, overlapping)))
	// A thread whose stack is in no list.
	stack := b.blob(repeat(0x5a, 0x30))
	context := amd64Context(amd64.CONTEXT_CONTROL|amd64.CONTEXT_INTEGER, 1, 2)
	contextRva := b.blob(context)
	b.stream(3, cat(u32s(1), threadRecord(0x44, 0x7000, 0x20010, [2]uint32{0x30, stack}, [2]uint32{uint32(len(context)), contextRva})))
	dump := mustOpen(t, b.finish(t))

	buf := make([]byte, 0x20)
	if err := dump.ReadVirtual(0x100f0, buf); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(buf[:0x10], first[0xf0:]) || !slices.Equal(buf[0x10:], repeat(0xcc, 0x10)) {
		t.Fatalf("read %x", buf)
	}

	stackBytes := make([]byte, 0x30)
	if err := dump.ReadVirtual(0x20010, stackBytes); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(stackBytes, repeat(0x5a, 0x30)) {
		t.Fatalf("stack %x", stackBytes)
	}
	s := dump.Info().Threads[0].Stack
	if s == nil || s.Start != 0x20010 || s.Size != 0x30 {
		t.Fatalf("stack %+v", s)
	}

	// A read running off the first block stops at the hole and names where
	// the capture resumes.
	across := make([]byte, 0x200)
	e := notCaptured(t, dump.ReadVirtual(0x10100, across))
	if e.Address != 0x10120 || e.Resumes == nil || *e.Resumes != 0x10200 {
		t.Fatalf("hole at %#x, resumes %v", e.Address, e.Resumes)
	}
	if e := notCaptured(t, dump.ReadVirtual(0x30000, buf)); e.Resumes != nil {
		t.Fatalf("resumes %#x", *e.Resumes)
	}

	// The page holding both Memory64List ranges reads in part.
	bytes, valid := readPageChunks(0x10000, 0x1000, dump.ReadVirtual)
	all := func(v []bool, want bool) bool {
		for _, x := range v {
			if x != want {
				return false
			}
		}
		return true
	}
	if !all(valid[:0x120], true) || !all(valid[0x120:0x200], false) ||
		!all(valid[0x200:0x280], true) || !all(valid[0x280:], false) {
		t.Fatal("valid map")
	}
	if !slices.Equal(bytes[0x200:0x280], second) {
		t.Fatal("second range bytes")
	}
}

func TestAMemoryRangeCutShortByTheFileKeepsWhatIsThere(t *testing.T) {
	b := newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	// Stored at the very end of the file, claiming more than follows.
	dataRva := uint32(len(b.data)) + 4 + 16 + 4
	b.stream(5, cat(u32s(1), u64s(0x5000), u32s(0x1000, dataRva)))
	bytes := b.finish(t)
	end := int(dataRva)
	bytes = append(bytes, make([]byte, max(0, end-len(bytes)))...)[:end]
	bytes = append(bytes, repeat(0x77, 0x10)...)
	dump := mustOpen(t, bytes)
	want := []MemoryRange{{Start: 0x5000, Length: 0x10, Offset: uint64(end)}}
	if !slices.Equal(dump.MemoryRanges(), want) {
		t.Fatalf("ranges %+v", dump.MemoryRanges())
	}
}

func TestDirectoryAndStreamBoundsAreChecked(t *testing.T) {
	// A directory claiming more entries than the file holds.
	b := newBuilder(1)
	b.systemInfo(testAMD64, testWin32NT)
	bytes := b.finish(t)
	binary.LittleEndian.PutUint32(bytes[8:], 0x0fff)
	if _, err := open(bytes); !errors.Is(err, base.ErrInvalidDump) {
		t.Fatalf("got %v", err)
	}

	// A module list whose location leaves the file is noted and skipped.
	b = newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	b.streams = append(b.streams, [3]uint32{4, 0x1000, 0x7fff_0000})
	dump := mustOpen(t, b.finish(t))
	if len(dump.Info().Modules) != 0 {
		t.Fatal("modules listed")
	}
	if !noteContains(dump.Info(), "ModuleListStream", "leaves the file") {
		t.Fatalf("notes %q", dump.Info().Notes)
	}

	// No SystemInfoStream: the architecture is unknown.
	b = newBuilder(0)
	if _, err := open(b.finish(t)); !errors.Is(err, base.ErrInvalidDump) {
		t.Fatalf("got %v", err)
	}
}

func TestBreakpadAndUnsupportedArchitecturesAreRefused(t *testing.T) {
	b := newBuilder(1)
	b.systemInfo(testAMD64, 0x8201)
	_, err := open(b.finish(t))
	if err == nil {
		t.Fatal("a Linux minidump is refused")
	}
	if !errors.Is(err, base.ErrUnsupportedDump) || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("got %v", err)
	}

	b = newBuilder(1)
	b.systemInfo(0, testWin32NT)
	_, err = open(b.finish(t))
	if err == nil {
		t.Fatal("an x86 minidump is refused")
	}
	if !errors.Is(err, base.ErrUnsupportedArchitecture) || !strings.Contains(err.Error(), "x86") {
		t.Fatalf("got %v", err)
	}
}

func TestModuleRecordsCarryNameVersionAndCodeviewIdentity(t *testing.T) {
	b := newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	name := b.string(`C:\Windows\System32\ntdll.dll`)
	codeview := cat([]byte("RSDS"), u32s(0x1234_5678),
		binary.LittleEndian.AppendUint16(nil, 0x9abc), binary.LittleEndian.AppendUint16(nil, 0xdef0),
		[]byte{1, 2, 3, 4, 5, 6, 7, 8}, u32s(3), []byte("ntdll.pdb\x00"))
	codeviewRva := b.blob(codeview)
	var version [13]uint32
	version[0] = 0xfeef_04bd
	version[2] = 10 << 16
	version[3] = (26100 << 16) | 9444
	version[4] = 10 << 16
	version[5] = 26100 << 16
	module := cat(u64s(0x7ff9_4926_0000), u32s(0x267000, 0xabcd, 0x1122_3344, name), u32s(version[:]...),
		u32s(uint32(len(codeview)), codeviewRva, 0, 0), u64s(0, 0))
	if len(module) != 108 {
		t.Fatalf("module record is %d bytes", len(module))
	}
	b.stream(4, cat(u32s(1), module))
	dump := mustOpen(t, b.finish(t))

	m := &dump.Info().Modules[0]
	if m.Path != `C:\Windows\System32\ntdll.dll` {
		t.Fatalf("path %q", m.Path)
	}
	if m.Version.File != "10.0.26100.9444" {
		t.Fatalf("version %q", m.Version.File)
	}
	info := m.ToModuleInfo()
	if info.Name != "ntdll.dll" || info.ShortName != "ntdll" {
		t.Fatalf("name %q short %q", info.Name, info.ShortName)
	}
	if info.TimeDateStamp == nil || *info.TimeDateStamp != 0x1122_3344 {
		t.Fatal("timestamp")
	}
	if info.Size != 0x267000 {
		t.Fatalf("size %#x", info.Size)
	}
	cv := info.CodeView
	if cv == nil || cv.Format != pe.CodeViewRSDS {
		t.Fatalf("expected an RSDS record, got %+v", cv)
	}
	if cv.GUID.Data1 != 0x1234_5678 || cv.GUID.Data4 != [8]byte{1, 2, 3, 4, 5, 6, 7, 8} || cv.Age != 3 || cv.Path != "ntdll.pdb" {
		t.Fatalf("codeview %+v", cv)
	}
	if name, ok := dump.Info().ProcessName(); !ok || name != "ntdll.dll" {
		t.Fatalf("process name %q", name)
	}
}

func TestAmd64ContextsAreCheckedAndThreadStreamsMergeByThreadId(t *testing.T) {
	b := newBuilder(5)
	b.systemInfo(testAMD64, testWin32NT)
	good := amd64Context(amd64.CONTEXT_CONTROL|amd64.CONTEXT_INTEGER, 0x7ff9_4651_1344, 0xf3_5cfa_f788)
	goodRva := b.blob(good)
	// Control registers but no integer ones: not enough to place a thread.
	partial := amd64Context(amd64.CONTEXT_CONTROL, 1, 2)
	partialRva := b.blob(partial)
	size := uint32(amd64.ContextSize)
	b.stream(3, cat(u32s(3),
		threadRecord(0x10, 0, 0, [2]uint32{0, 0}, [2]uint32{size, goodRva}),
		threadRecord(0x20, 0, 0, [2]uint32{0, 0}, [2]uint32{size, partialRva}),
		threadRecord(0x30, 0, 0, [2]uint32{0, 0}, [2]uint32{0x100, goodRva})))
	// Thread info and names, in another order than the thread list.
	info := u32s(12, 64, 2)
	for _, tid := range []uint32{0x30, 0x10} {
		info = cat(info, u32s(tid, 0, 0, 0), u64s(0, 0, 0, 0, 0x1000+uint64(tid), 0xf))
	}
	b.stream(17, info)
	name := b.string("worker")
	b.stream(24, cat(u32s(1, 0x20), u64s(uint64(name))))
	dump := mustOpen(t, b.finish(t))
	threads := dump.Info().Threads

	m := arch.Amd64.RegisterMap()
	if threads[0].Context == nil {
		t.Fatalf("context: %v", *threads[0].ContextError)
	}
	registers := arch.Amd64.RegisterBuffer(threads[0].Context)
	for _, c := range []struct {
		name string
		want uint64
	}{{"rip", 0x7ff9_4651_1344}, {"rsp", 0xf3_5cfa_f788}, {"cr3", 0}} {
		if got, err := m.ReadU64(c.name, registers); err != nil || got != c.want {
			t.Fatalf("%s = %#x, %v", c.name, got, err)
		}
	}
	// Lacking integer registers, or shorter than a CONTEXT: unusable.
	if threads[1].ContextError == nil || threads[1].Context != nil {
		t.Fatal("thread 1 context is usable")
	}
	if threads[2].ContextError == nil || threads[2].Context != nil {
		t.Fatal("thread 2 context is usable")
	}

	if threads[0].Times.StartAddress != 0x1010 || threads[2].Times.StartAddress != 0x1030 {
		t.Fatal("start addresses")
	}
	if threads[1].Times != nil {
		t.Fatal("thread 1 has times")
	}
	if threads[1].Name == nil || *threads[1].Name != "worker" {
		t.Fatal("thread 1 name")
	}

	// Only the groups the flags mark are registers of the context.
	values := arch.Amd64.ContextRegisters(threads[0].Context)
	if values["rip"] != 0x7ff9_4651_1344 {
		t.Fatalf("rip %#x", values["rip"])
	}
	for _, absent := range []string{"dr7", "xmm0l", "cr3"} {
		if _, ok := values[absent]; ok {
			t.Fatalf("%s present", absent)
		}
	}
}

// The parse half of ntoseye's test; its UserDumpBackend half is not ported.
func TestArm64ThreadsAndTheExceptionStreamCarryTheirContexts(t *testing.T) {
	b := newBuilder(3)
	b.systemInfo(testARM64, testWin32NT)
	threadContext := make([]byte, arm64.ContextSize)
	base.WriteU32(threadContext, 0, arm64.CONTEXT_CONTROL|arm64.CONTEXT_INTEGER)
	base.WriteU64(threadContext, arm64.OffsetPc, 0x7ffa_0000_1000)
	threadRva := b.blob(threadContext)
	exceptionContext := slices.Clone(threadContext)
	base.WriteU64(exceptionContext, arm64.OffsetPc, 0x7ffa_0000_2000)
	exceptionRva := b.blob(exceptionContext)
	size := uint32(arm64.ContextSize)
	b.stream(3, cat(u32s(2),
		threadRecord(0x100, 0, 0, [2]uint32{0, 0}, [2]uint32{size, threadRva}),
		threadRecord(0x200, 0, 0, [2]uint32{0, 0}, [2]uint32{size, threadRva})))
	information := make([]uint64, 15)
	information[0], information[1] = 7, 9
	exception := cat(u32s(0x200, 0, 0xe0d7_e5e1, 1), u64s(0, 0x7ffa_0000_2000), u32s(2, 0),
		u64s(information...), u32s(size, exceptionRva))
	if len(exception) != 168 {
		t.Fatalf("exception stream is %d bytes", len(exception))
	}
	b.stream(6, exception)
	dump := mustOpen(t, b.finish(t))
	info := dump.Info()

	if info.Arch != arch.Arm64 {
		t.Fatalf("arch %v", info.Arch)
	}
	m := arch.Arm64.RegisterMap()
	thread := arch.Arm64.RegisterBuffer(info.Threads[0].Context)
	if pc, err := m.ReadU64("pc", thread); err != nil || pc != 0x7ffa_0000_1000 {
		t.Fatalf("pc %#x, %v", pc, err)
	}

	e := info.Exception
	if e.ThreadID != 0x200 || e.Code != 0xe0d7_e5e1 || !slices.Equal(e.Parameters, []uint64{7, 9}) {
		t.Fatalf("exception %+v", e)
	}
	if e.Context == nil {
		t.Fatalf("exception context: %v", *e.ContextError)
	}
	registers := arch.Arm64.ContextRegisters(e.Context)
	if registers["pc"] != 0x7ffa_0000_2000 {
		t.Fatalf("pc %#x", registers["pc"])
	}
}

// handleDescriptor is a MINIDUMP_HANDLE_DESCRIPTOR, padded to size bytes
// (40 for MINIDUMP_HANDLE_DESCRIPTOR_2).
func handleDescriptor(handle uint64, names [2]uint32, counts [4]uint32, size int) []byte {
	record := cat(u64s(handle), u32s(names[0], names[1]), u32s(counts[:]...))
	return append(record, make([]byte, size-len(record))...)
}

func TestHandleDataReadsBothDescriptorSizesAndKeepsAHandleWhoseNameIsUnreadable(t *testing.T) {
	for _, size := range []int{32, 40} {
		b := newBuilder(2)
		b.systemInfo(testAMD64, testWin32NT)
		file := b.string("File")
		path := b.string(`\Device\HarddiskVolume3\Windows`)
		stream := cat(u32s(16, uint32(size), 3, 0),
			handleDescriptor(4, [2]uint32{file, path}, [4]uint32{0, 0x10_0020, 1, 32769}, size),
			// An object name outside the file.
			handleDescriptor(8, [2]uint32{file, 0x7fff_0000}, [4]uint32{2, 0x1f_0003, 1, 2}, size),
			// The third descriptor is cut off by the stream's end.
			make([]byte, size/2))
		b.stream(12, stream)
		dump := mustOpen(t, b.finish(t))
		info := dump.Info()
		handles := info.Handles

		if len(handles) != 2 {
			t.Fatalf("descriptor size %d: %d handles", size, len(handles))
		}
		h := handles[0]
		if h.Handle != 4 || h.TypeName == nil || *h.TypeName != "File" ||
			h.ObjectName == nil || *h.ObjectName != `\Device\HarddiskVolume3\Windows` ||
			h.GrantedAccess != 0x10_0020 || h.HandleCount != 1 || h.PointerCount != 32769 {
			t.Fatalf("handle 0: %+v", h)
		}
		if handles[1].Attributes != 2 || handles[1].ObjectName != nil {
			t.Fatalf("handle 1: %+v", handles[1])
		}
		if !noteContains(info, "handle 0x8 object name") || !noteContains(info, "holds 2 of its 3") {
			t.Fatalf("notes %q", info.Notes)
		}
	}

	// A descriptor size too small for the record is refused as a whole; a
	// dump without the stream has no handle list at all.
	b := newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	b.stream(12, u32s(16, 24, 1, 0, 0, 0, 0, 0, 0, 0))
	dump := mustOpen(t, b.finish(t))
	if h := dump.Info().Handles; h == nil || len(h) != 0 {
		t.Fatalf("handles %v", h)
	}
	b = newBuilder(1)
	b.systemInfo(testAMD64, testWin32NT)
	if h := mustOpen(t, b.finish(t)).Info().Handles; h != nil {
		t.Fatalf("handles %v", h)
	}
}

func TestHandleObjectInformationDecodesAndJoinsAMutantsOwnerAndState(t *testing.T) {
	b := newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	link := func(next, kind uint32, body []byte) []byte {
		return cat(u32s(next, kind, uint32(len(body))), body)
	}
	// A mutant's state follows its owner, as Windows writes them.
	// MUTANT_BASIC_INFORMATION: a count of 1 (free), then the two flags.
	state := cat(u32s(1), []byte{0, 0, 0, 0})
	mutantState := b.blob(link(0, 2, state))
	mutant := b.blob(link(mutantState, 3, u64s(0xe24, 0x278c)))
	// THREAD_BASIC_INFORMATION: status and padding, TEB, client ID,
	// affinity, priority and base priority.
	basic := cat(u32s(0x103, 0), u64s(0xf3_5d17_2000, 0xe24, 0x278c, 0xf), u32s(10, 0))
	thread := b.blob(link(0, 1, basic))
	descriptor := func(handle uint64, info uint32) []byte {
		return cat(handleDescriptor(handle, [2]uint32{0, 0}, [4]uint32{0, 0, 1, 1}, 32), u32s(info, 0))
	}
	b.stream(12, cat(u32s(16, 40, 3, 0), descriptor(0x68, mutant), descriptor(0x21c, thread), descriptor(0x4, 0)))
	dump := mustOpen(t, b.finish(t))
	handles := dump.Info().Handles

	oi := handles[0].ObjectInfo
	if oi == nil || oi.Kind != HandleObjectMutant || oi.Mutant == nil {
		t.Fatalf("%+v", oi)
	}
	mu := oi.Mutant
	if mu.CurrentCount != 1 || mu.OwnerProcessID == nil || *mu.OwnerProcessID != 0xe24 ||
		mu.OwnerThreadID == nil || *mu.OwnerThreadID != 0x278c {
		t.Fatalf("mutant %+v", mu)
	}
	oi = handles[1].ObjectInfo
	if oi == nil || oi.Kind != HandleObjectThread || oi.Thread == nil {
		t.Fatalf("%+v", oi)
	}
	th := oi.Thread
	if th.ExitStatus != 0x103 || th.Teb != 0xf3_5d17_2000 || th.ThreadID != 0x278c || th.Priority != 10 || th.BasePriority != 0 {
		t.Fatalf("thread %+v", th)
	}
	if handles[2].ObjectInfo != nil {
		t.Fatalf("%+v", handles[2].ObjectInfo)
	}
}

func memoryInfoEntry(base, size uint64, state, protect, kind uint32) []byte {
	return cat(u64s(base, base), u32s(protect, 0), u64s(size), u32s(state, protect, kind, 0))
}

func regionBases(regions []MemoryRegion) []uint64 {
	var out []uint64
	for _, r := range regions {
		out = append(out, r.Base)
	}
	return out
}

func TestMemoryInfoRegionsAreSortedAndOverlapsAndEmptyRegionsDropped(t *testing.T) {
	b := newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	stream := cat(u32s(16, 48), u64s(4),
		memoryInfoEntry(0x20000, 0x3000, 0x1000, 0x04, 0x20000),
		memoryInfoEntry(0x10000, 0x10000, 0x10000, 0x01, 0),
		// Overlaps the region at 0x20000.
		memoryInfoEntry(0x21000, 0x1000, 0x1000, 0x20, 0x100_0000),
		memoryInfoEntry(0x40000, 0, 0x1000, 0x04, 0x20000))
	b.stream(16, stream)
	dump := mustOpen(t, b.finish(t))
	info := dump.Info()

	if got := regionBases(info.Regions); !slices.Equal(got, []uint64{0x10000, 0x20000}) {
		t.Fatalf("bases %#x", got)
	}
	if r := info.Region(0x22fff); r == nil || r.Base != 0x20000 {
		t.Fatalf("region %+v", r)
	}
	if r := info.Region(0x1ffff); r == nil || r.State != 0x10000 {
		t.Fatalf("region %+v", r)
	}
	if info.Region(0x23000) != nil {
		t.Fatal("region at 0x23000")
	}
	if !noteContains(info, "invalid size") || !noteContains(info, "overlapping") {
		t.Fatalf("notes %q", info.Notes)
	}
}

func TestAMemoryRegionEndingAtTheTopOfTheAddressSpaceStillDropsOverlaps(t *testing.T) {
	b := newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	top := ^uint64(0) - 0xfff
	b.stream(16, cat(u32s(16, 48), u64s(2),
		memoryInfoEntry(top, 0x1000, 0x1000, 0x04, 0x20000),
		memoryInfoEntry(^uint64(0), 1, 0x1000, 0x04, 0x20000)))
	dump := mustOpen(t, b.finish(t))
	info := dump.Info()

	if got := regionBases(info.Regions); !slices.Equal(got, []uint64{top}) {
		t.Fatalf("bases %#x", got)
	}
	if !noteContains(info, "overlapping") {
		t.Fatalf("notes %q", info.Notes)
	}
}

func TestFunctionTablesFollowTheirPaddingAndResolveCodeOutsideModules(t *testing.T) {
	b := newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	native := repeat(0xaa, 136)
	descriptor := func(minimum, maximum, tableBase uint64, count, pad uint32) []byte {
		return cat(u64s(minimum, maximum, tableBase), u32s(count, pad), native)
	}
	// A header followed by 4 bytes of padding, as dbghelp writes it.
	stream := cat(u32s(24, 32, 136, 12, 3, 4, 0),
		// Entries out of order, one empty and one overlapping its
		// neighbour; then 4 bytes of padding.
		descriptor(0x7ff8_0000_0020, 0x7ff8_0001_0000, 0x7ff8_0000_0020, 4, 4),
		u32s(0x200, 0x280, 0x900),
		u32s(0x100, 0x180, 0x800),
		u32s(0x300, 0x300, 0xa00),
		u32s(0x150, 0x1a0, 0xb00),
		u32s(0),
		// No padding after this one.
		descriptor(0x7ff8_0002_0000, 0x7ff8_0003_0000, 0x7ff8_0002_0000, 1, 0),
		u32s(0x10, 0x40, 0x1000),
		// Claims more entries than the stream holds.
		descriptor(0x7ff8_0004_0000, 0x7ff8_0005_0000, 0x7ff8_0004_0000, 99, 0))
	b.stream(13, stream)
	dump := mustOpen(t, b.finish(t))
	info := dump.Info()

	if len(info.FunctionTables) != 2 {
		t.Fatalf("%d tables", len(info.FunctionTables))
	}
	var begins []uint32
	for _, entry := range info.FunctionTables[0].Entries {
		begins = append(begins, entry.Begin)
	}
	if !slices.Equal(begins, []uint32{0x100, 0x200}) {
		t.Fatalf("begins %#x", begins)
	}
	tableBase, function, ok := info.DynamicFunction(0x7ff8_0000_0020 + 0x17f)
	if !ok || tableBase != 0x7ff8_0000_0020 || function.UnwindData != 0x800 {
		t.Fatalf("%#x %+v %v", tableBase, function, ok)
	}
	if _, function, ok := info.DynamicFunction(0x7ff8_0002_0030); !ok || function.UnwindData != 0x1000 {
		t.Fatalf("%+v %v", function, ok)
	}
	// Between entries, and in the table that was dropped.
	if _, _, ok := info.DynamicFunction(0x7ff8_0000_0020 + 0x1c0); ok {
		t.Fatal("between entries")
	}
	if _, _, ok := info.DynamicFunction(0x7ff8_0004_0010); ok {
		t.Fatal("dropped table")
	}
	if !noteContains(info, "2 of its 4 entries") || !noteContains(info, "more than the stream holds") {
		t.Fatalf("notes %q", info.Notes)
	}
}

// An ARM64 entry records no end: a packed entry's length is in its unwind
// data, and an .xdata entry's in its header in process memory, so an entry
// whose header the dump did not capture covers nothing.
func TestArm64FunctionTablesTakeTheirLengthsFromTheUnwindData(t *testing.T) {
	const tableBase uint64 = 0x7ff8_0000_0000
	b := newBuilder(3)
	b.systemInfo(testARM64, testWin32NT)
	// The .xdata header at tableBase + 0x800: a 0x20-instruction function.
	header := b.blob(u32s(0x20, 0))
	b.stream(5, cat(u32s(1), u64s(tableBase+0x800), u32s(8, header)))

	stream := cat(u32s(24, 32, 0, 8, 1, 0), u64s(tableBase, tableBase+0x1_0000, tableBase), u32s(3, 0),
		// Packed (flag 1), 0x10 instructions.
		u32s(0x100, 1|0x10<<2),
		// .xdata at 0x800, captured.
		u32s(0x200, 0x800),
		// .xdata at 0x900, not captured.
		u32s(0x300, 0x900))
	b.stream(13, stream)
	dump := mustOpen(t, b.finish(t))
	info := dump.Info()

	type found struct {
		base, unwind uint64
		ok           bool
	}
	unwindData := func(address uint64) found {
		fb, function, ok := info.DynamicFunction(address)
		if !ok {
			return found{}
		}
		return found{fb, uint64(function.UnwindData), true}
	}
	for _, c := range []struct {
		address uint64
		want    found
	}{
		{tableBase + 0x13c, found{tableBase, 0x41, true}},
		{tableBase + 0x140, found{}},
		{tableBase + 0x27c, found{tableBase, 0x800, true}},
		{tableBase + 0x280, found{}},
		{tableBase + 0x300, found{}},
	} {
		if got := unwindData(c.address); got != c.want {
			t.Fatalf("%#x: got %+v, want %+v", c.address, got, c.want)
		}
	}
	if !noteContains(info, "1 of its 3 entries") {
		t.Fatalf("notes %q", info.Notes)
	}
}

func TestMiscInfoRecordsProcessTimesAndTheTimeZoneInEffect(t *testing.T) {
	b := newBuilder(2)
	b.systemInfo(testAMD64, testWin32NT)
	misc := make([]byte, 232)
	// MISC1_PROCESS_ID | MISC1_PROCESS_TIMES | MISC3_TIMEZONE.
	copy(misc[:24], u32s(232, 0x43, 0x10f4, 1_791_700_000, 12, 3))
	binary.LittleEndian.PutUint32(misc[56:], 2)
	binary.LittleEndian.PutUint32(misc[60:], uint32(int32(300)))
	standard := utf16le("Eastern Standard Time")
	copy(misc[64:], standard)
	daylight := utf16le("Eastern Daylight Time")
	copy(misc[148:], daylight)
	daylightBias := int32(-60)
	binary.LittleEndian.PutUint32(misc[228:], uint32(daylightBias))
	b.stream(15, misc)
	dump := mustOpen(t, b.finish(t))
	info := dump.Info()

	if info.ProcessID == nil || *info.ProcessID != 0x10f4 {
		t.Fatal("process id")
	}
	if info.ProcessCreateTime == nil || *info.ProcessCreateTime != 1_791_700_000 {
		t.Fatal("create time")
	}
	if info.ProcessCPUTimes == nil || *info.ProcessCPUTimes != (ProcessCPUTimes{User: 12, Kernel: 3}) {
		t.Fatal("cpu times")
	}
	zone := info.TimeZone
	if zone == nil || zone.Bias != 240 || zone.Name != "Eastern Daylight Time" {
		t.Fatalf("zone %+v", zone)
	}
}

// A minidump that WriteMinidump writes reads back as what it was written
// from: the system, the process's ID and times, each thread with its TEB,
// context, captured stack and times (a thread without a context says so),
// each module with its path and CodeView record, the regions, and the
// memory, with a page that could not be read and a demand-zero page, which
// is not read, as zeros.
func TestAWrittenMinidumpReadsBackAsWritten(t *testing.T) {
	a := arch.Amd64
	m := a.RegisterMap()
	context := make([]byte, a.ContextSize())
	if err := m.WriteU64("rip", context, 0x7ff6_1000_1234); err != nil {
		t.Fatal(err)
	}
	if err := m.WriteU64("rsp", context, 0x10_1f00); err != nil {
		t.Fatal(err)
	}
	flags := a.ContextFlags()
	base.WriteU32(context, flags.Offset, flags.Control|flags.Integer|flags.Segments)
	rsds := cat([]byte("RSDS"), repeat(0x11, 16), u32s(3), []byte("app.pdb\x00"))
	thread := func(tid uint32, context []byte, stack *AddressRange, name *string) MinidumpThread {
		return MinidumpThread{
			Tid:           tid,
			Teb:           0x7ff_e000 + uint64(tid),
			Priority:      8,
			PriorityClass: 0x20,
			SuspendCount:  1,
			Context:       context,
			Stack:         stack,
			CreateTime:    133_000_000_000_000_000,
			ExitTime:      0,
			KernelTime:    20,
			UserTime:      30,
			StartAddress:  0x7ff6_1000_0100,
			Name:          name,
		}
	}
	ptr := func(s string) *string { return &s }
	// VS_FIXEDFILEINFO of version 10.0.26100.1.
	var version [13]uint32
	version[0] = 0xfeef_04bd
	version[1] = 0x1_0000
	version[2] = 10 << 16
	version[3] = (26100 << 16) | 1
	version[4] = 10 << 16
	version[5] = (26100 << 16) | 1
	bias := int32(300)
	process := &MinidumpProcess{
		System: MinidumpSystem{
			Arch: a, Major: 10, Minor: 0, Build: 26100, Processors: 4,
			ProcessorLevel: 6, ProcessorRevision: 0x5e03, ProductType: 1,
		},
		TimeDateStamp: 1_760_000_000,
		Pid:           4242,
		Times:         &MinidumpProcessTimes{Create: 1_759_999_000, User: 3, Kernel: 1},
		Threads: []MinidumpThread{
			thread(0x1234, context, &AddressRange{0x10_1f00, 0x10_3000}, ptr("worker")),
			thread(0x99, nil, nil, nil),
		},
		Modules: []MinidumpModule{{
			Base: 0x7ff6_1000_0000, Size: 0x2_0000, Checksum: 7, TimeDateStamp: 0x5000_0000,
			Path: `C:\app\app.exe`, CodeView: rsds, Version: &version,
		}},
		Regions: []MinidumpRegion{{
			Base: 0x10_0000, AllocationBase: 0x10_0000, AllocationProtect: 4, Size: 0x4000,
			State: 0x1000, Protect: 4, Kind: 0x2_0000,
		}},
		Memory: []AddressRange{{0x10_1000, 0x10_3000}, {0x20_0000, 0x20_2000}},
		Zero:   []AddressRange{{0x20_1000, 0x20_2000}},
		Handles: []MinidumpHandle{{
			Handle: 0x10, TypeName: ptr("File"), ObjectName: ptr(`\Device\Null`),
			Attributes: 0, GrantedAccess: 0x12_019f, HandleCount: 1, PointerCount: 32,
		}},
		Unloaded: []MinidumpUnloadedModule{{
			Base: 0x7ff6_3000_0000, Size: 0x9000, Checksum: 3, TimeDateStamp: 0x6000_0000, Name: "old.dll",
		}},
		BuildString:  ptr("26100.1.amd64fre.ge_release.240331-1435"),
		TimeZoneBias: &bias,
		Exception: &MinidumpException{
			Tid: 0x1234, Code: 0xc000_0005, Flags: 0, Record: 0, Address: 0x7ff6_1000_1234,
			Parameters: []uint64{1, 0xdead},
		},
	}
	path := filepath.Join(t.TempDir(), "ntoseye-minidump-writer.dmp")
	unreadable, err := WriteMinidump(path, process, func(address uint64, page []byte) bool {
		// 0x20_0000 is unreadable, and the demand-zero page after it is
		// never read; every other byte is its page's.
		if address == 0x20_1000 {
			t.Error("a demand-zero page was read")
		}
		for i := range page {
			page[i] = byte(address >> 12)
		}
		return address != 0x20_0000
	}, func() bool { return false }, func() {})
	if err != nil {
		t.Fatal(err)
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if unreadable != 1 {
		t.Fatalf("unreadable %d", unreadable)
	}

	parsed, err := Parse(bytes)
	if err != nil {
		t.Fatal(err)
	}
	info := &parsed.Info
	if info.Arch != arch.Amd64 || info.TimeDateStamp != 1_760_000_000 {
		t.Fatalf("arch %v time %d", info.Arch, info.TimeDateStamp)
	}
	sys := info.System
	if sys.MajorVersion != 10 || sys.MinorVersion != 0 || sys.BuildNumber != 26100 ||
		sys.NumberOfProcessors != 4 || sys.ProcessorLevel != 6 || sys.ProcessorRevision != 0x5e03 {
		t.Fatalf("system %+v", sys)
	}
	if info.ProcessID == nil || *info.ProcessID != 4242 {
		t.Fatal("process id")
	}
	if info.ProcessCreateTime == nil || *info.ProcessCreateTime != 1_759_999_000 {
		t.Fatal("create time")
	}
	if info.ProcessCPUTimes == nil || *info.ProcessCPUTimes != (ProcessCPUTimes{User: 3, Kernel: 1}) {
		t.Fatal("cpu times")
	}

	if len(info.Threads) != 2 {
		t.Fatalf("%d threads", len(info.Threads))
	}
	first := &info.Threads[0]
	if first.Tid != 0x1234 || first.Teb != 0x7ff_f234 || first.SuspendCount != 1 {
		t.Fatalf("thread %+v", first)
	}
	if first.Context == nil {
		t.Fatalf("a usable context: %v", *first.ContextError)
	}
	if rip, err := m.ReadU64("rip", first.Context); err != nil || rip != 0x7ff6_1000_1234 {
		t.Fatalf("rip %#x %v", rip, err)
	}
	if rsp, err := m.ReadU64("rsp", first.Context); err != nil || rsp != 0x10_1f00 {
		t.Fatalf("rsp %#x %v", rsp, err)
	}
	if s := first.Stack; s == nil || s.Start != 0x10_1f00 || s.Size != 0x1100 {
		t.Fatalf("the stack is captured: %+v", s)
	}
	times := first.Times
	if times == nil || times.KernelTime != 20 || times.UserTime != 30 || times.CreateTime != 133_000_000_000_000_000 {
		t.Fatalf("thread times %+v", times)
	}
	if info.Threads[1].ContextError == nil {
		t.Fatal("thread 0x99 has a context")
	}
	if first.Name == nil || *first.Name != "worker" || info.Threads[1].Name != nil {
		t.Fatal("thread names")
	}

	module := &info.Modules[0]
	if module.Base != 0x7ff6_1000_0000 || module.Size != 0x2_0000 || module.Checksum != 7 ||
		module.TimeDateStamp != 0x5000_0000 || module.Path != `C:\app\app.exe` {
		t.Fatalf("module %+v", module)
	}
	if cv := module.CodeView; cv == nil || cv.Format != pe.CodeViewRSDS || cv.Age != 3 || cv.Path != "app.pdb" {
		t.Fatalf("expected an RSDS record, got %+v", cv)
	}
	if v := module.Version; v == nil || *v != (UserModuleVersion{File: "10.0.26100.1", Product: "10.0.26100.1"}) {
		t.Fatalf("version %+v", v)
	}

	handles := info.Handles
	if handles == nil || len(handles) != 1 {
		t.Fatalf("handle data %v", handles)
	}
	h := handles[0]
	if h.Handle != 0x10 || h.TypeName == nil || *h.TypeName != "File" || h.ObjectName == nil ||
		*h.ObjectName != `\Device\Null` || h.GrantedAccess != 0x12_019f || h.HandleCount != 1 || h.PointerCount != 32 {
		t.Fatalf("handle %+v", h)
	}
	if len(info.UnloadedModules) != 1 {
		t.Fatalf("%d unloaded", len(info.UnloadedModules))
	}
	if u := info.UnloadedModules[0]; u.Base != 0x7ff6_3000_0000 || u.Size != 0x9000 || u.Name != "old.dll" {
		t.Fatalf("unloaded %+v", u)
	}
	if info.BuildString == nil || *info.BuildString != "26100.1.amd64fre.ge_release.240331-1435" {
		t.Fatal("build string")
	}
	if info.TimeZone == nil || info.TimeZone.Bias != 300 {
		t.Fatalf("time zone %+v", info.TimeZone)
	}
	e := info.Exception
	if e == nil || e.ThreadID != 0x1234 || e.Code != 0xc000_0005 || e.Address != 0x7ff6_1000_1234 ||
		!slices.Equal(e.Parameters, []uint64{1, 0xdead}) {
		t.Fatalf("an exception stream: %+v", e)
	}
	if e.Context == nil {
		t.Fatalf("the raising thread's context: %v", *e.ContextError)
	}
	if rip, err := m.ReadU64("rip", e.Context); err != nil || rip != 0x7ff6_1000_1234 {
		t.Fatalf("rip %#x %v", rip, err)
	}

	regions := info.Regions
	if len(regions) != 1 || regions[0].Base != 0x10_0000 || regions[0].Size != 0x4000 || regions[0].State != 0x1000 {
		t.Fatalf("a memory-info list: %+v", regions)
	}

	var ranges [][2]uint64
	for _, r := range parsed.Memory {
		ranges = append(ranges, [2]uint64{r.Start, r.Length})
	}
	if !slices.Equal(ranges, [][2]uint64{{0x10_1000, 0x2000}, {0x20_0000, 0x2000}}) {
		t.Fatalf("ranges %#x", ranges)
	}
	at := func(address uint64) byte {
		for _, r := range parsed.Memory {
			if r.Start <= address && address < r.Start+r.Length {
				return bytes[r.Offset+address-r.Start]
			}
		}
		t.Fatalf("%#x not captured", address)
		return 0
	}
	for _, c := range []struct {
		address uint64
		want    byte
	}{{0x10_1000, 0x01}, {0x10_2fff, 0x02}, {0x20_0000, 0}, {0x20_1fff, 0}} {
		if got := at(c.address); got != c.want {
			t.Fatalf("%#x: %#x, want %#x", c.address, got, c.want)
		}
	}
}

// Not in ntoseye: memoryMap replaces its BTreeMap, so it is checked against
// a byte-by-byte model of "the earlier range wins" for random inserts.
func TestMemoryMapKeepsTheEarlierRangeWhereRangesOverlap(t *testing.T) {
	seed := uint64(1)
	next := func(n uint64) uint64 {
		seed = seed*6364136223846793005 + 1442695040888963407
		return (seed >> 33) % n
	}
	for round := 0; round < 200; round++ {
		m := &memoryMap{}
		const space = 256
		var owner [space]int // 1 + index of the range that holds the byte
		var file [space]uint64
		for index := 1; index <= 12; index++ {
			start, length := next(space), 1+next(40)
			length = min(length, space-start)
			offset := 1000 * uint64(index)
			m.add(start, length, offset)
			for at := start; at < start+length; at++ {
				if owner[at] == 0 {
					owner[at], file[at] = index, offset+(at-start)
				}
			}
		}
		ranges := m.ranges()
		var got [space]uint64
		var covered [space]bool
		for i, r := range ranges {
			if i > 0 && ranges[i-1].Start+ranges[i-1].Length > r.Start {
				t.Fatalf("round %d: ranges overlap: %+v", round, ranges)
			}
			for at := r.Start; at < r.Start+r.Length; at++ {
				got[at], covered[at] = r.Offset+(at-r.Start), true
			}
		}
		for at := range space {
			if covered[at] != (owner[at] != 0) || (covered[at] && got[at] != file[at]) {
				t.Fatalf("round %d: byte %#x maps to %d (covered %v), want %d", round, at, got[at], covered[at], file[at])
			}
		}
	}
}

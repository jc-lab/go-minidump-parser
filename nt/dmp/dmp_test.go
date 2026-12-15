package dmp

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/base"
)

func TestDumpOpenRejectsUnsupportedMachineTypes(t *testing.T) {
	if a, err := DumpArch(uint32(arch.IMAGE_FILE_MACHINE_AMD64)); err != nil || a != arch.Amd64 {
		t.Errorf("AMD64: %v %v", a, err)
	}
	if a, err := DumpArch(uint32(arch.IMAGE_FILE_MACHINE_ARM64)); err != nil || a != arch.Arm64 {
		t.Errorf("ARM64: %v %v", a, err)
	}
	_, err := DumpArch(uint32(arch.IMAGE_FILE_MACHINE_I386))
	if err == nil || !strings.Contains(err.Error(), "I386 crash dump") {
		t.Errorf("I386: %v", err)
	}
}

// amd64Registers is an AMD64 register file holding values, by name.
func amd64Registers(t *testing.T, values []SpecialRegister) RegisterFile {
	t.Helper()
	m := arch.Amd64.RegisterMap()
	record := make([]byte, amd64.ContextSize)
	for _, v := range values {
		if err := m.WriteU64(v.Name, record, v.Value); err != nil {
			t.Fatal(err)
		}
	}
	return RegisterFileFromContext(arch.Amd64, record)
}

func makeTestInfo(t *testing.T) DmpInfo {
	return DmpInfo{
		DirectoryTableBase:   0x1ad000,
		BugCheckCode:         0x50,
		BugCheckParameters:   [4]uint64{0xdead, 0, 0, 0},
		NumberProcessors:     1,
		TriageSignatureValid: true,
		Context: amd64Registers(t, []SpecialRegister{
			{"rax", 0x1111111111111111},
			{"rbx", 0x2222222222222222},
			{"rcx", 0x3333333333333333},
			{"rdx", 0x4444444444444444},
			{"rsi", 0x5555555555555555},
			{"rdi", 0x6666666666666666},
			{"rbp", 0x7777777777777777},
			{"rsp", 0x8888888888888888},
			{"r8", 0x0808080808080808},
			{"r9", 0x0909090909090909},
			{"r10", 0x1010101010101010},
			{"r11", 0x1111111111111111},
			{"r12", 0x1212121212121212},
			{"r13", 0x1313131313131313},
			{"r14", 0x1414141414141414},
			{"r15", 0x1515151515151515},
			{"rip", 0xfffff80012345678},
			{"eflags", 0x246},
			{"cs", 0x10},
			{"ds", 0x2b},
			{"es", 0x2b},
			{"fs", 0x53},
			{"gs", 0x2b},
			{"ss", 0x18},
		}),
	}
}

func TestDmpBackendThreadListAndSwitching(t *testing.T) {
	info := makeTestInfo(t)
	info.NumberProcessors = 4
	backend := NewDmpBackend(&info)

	if threads := backend.ThreadList(); !slices.Equal(threads, []string{"p1.1", "p1.2", "p1.3", "p1.4"}) {
		t.Errorf("threads = %v", threads)
	}
	if id := backend.StoppedThreadID(); id != "p1.1" {
		t.Errorf("stopped = %s", id)
	}

	if err := backend.SetCurrentThread("p1.3"); err != nil {
		t.Fatal(err)
	}
	if id := backend.StoppedThreadID(); id != "p1.3" {
		t.Errorf("stopped = %s", id)
	}

	if backend.SetCurrentThread("p1.5") == nil {
		t.Error("p1.5 accepted")
	}
	if backend.SetCurrentThread("garbage") == nil {
		t.Error("garbage accepted")
	}
}

func newForTest(pages PhysmemMap, info DmpInfo) *DmpMem {
	return newDmpMem(make([]byte, 1), pages, nil, info)
}

func newTriageForTest(data []byte, blocks []TriageBlock, info DmpInfo) *DmpMem {
	return newDmpMem(data, nil, blocks, info)
}

func TestDmpMemLookup(t *testing.T) {
	pages := PhysmemMap{
		{0x0000, 0x2000},
		{0x1000, 0x3000},
		{0x2000, 0x4000},
		{0x5000, 0x5000},
		{0x10000, 0x6000},
	}
	mem := newForTest(pages, makeTestInfo(t))

	type hit struct {
		offset    uint64
		available int
		ok        bool
	}
	lookup := func(addr uint64) hit {
		offset, available, ok := mem.lookup(addr)
		return hit{offset, available, ok}
	}
	for _, c := range []struct {
		addr uint64
		want hit
	}{
		{0x0000, hit{0x2000, 0x1000, true}},
		{0x0100, hit{0x2100, 0x0F00, true}},
		{0x0FFF, hit{0x2FFF, 0x0001, true}},
		{0x1000, hit{0x3000, 0x1000, true}},
		{0x1500, hit{0x3500, 0x0B00, true}},
		{0x5000, hit{0x5000, 0x1000, true}},
		{0x3000, hit{}},
		{0x4000, hit{}},
		{0x8000, hit{}},
	} {
		if got := lookup(c.addr); got != c.want {
			t.Errorf("lookup(%#x) = %+v, want %+v", c.addr, got, c.want)
		}
	}
}

func TestPhysicalReadOverflowReturnsBadAddress(t *testing.T) {
	data := bytes.Repeat([]byte{0x5a}, pageSize)
	page := ^uint64(0) - (base.PageSize - 1)
	mem := newDmpMem(data, PhysmemMap{{page, 0}}, nil, makeTestInfo(t))

	buf := make([]byte, 4)
	if err := mem.ReadPhysical(base.PhysAddr(^uint64(0)-1), buf); !errors.Is(err, base.ErrBadPhysicalAddress) {
		t.Errorf("err = %v", err)
	}
}

func setRipRsp(regs []byte, rip, rsp uint64) {
	base.WriteU64(regs, amd64.OffsetRip, rip)
	base.WriteU64(regs, amd64.OffsetRsp, rsp)
}

func TestCrashProcessorSelectedFromMatchingPrcbContext(t *testing.T) {
	info := makeTestInfo(t)
	info.NumberProcessors = 4
	backend := NewDmpBackend(&info)

	for i, regs := range backend.perCPURegisters {
		if i == 2 {
			setRipRsp(regs, info.Context.InstructionPointer(), info.Context.StackPointer())
		} else {
			setRipRsp(regs, 0xfffff800aaaa0000+uint64(i), 0xfffff800bbbb0000+uint64(i))
		}
	}

	backend.selectCrashProcessor()
	if backend.currentProcessor != 2 {
		t.Errorf("current = %d", backend.currentProcessor)
	}
	if id := backend.StoppedThreadID(); id != "p1.3" {
		t.Errorf("stopped = %s", id)
	}
}

func TestCrashProcessorFallsBackToHeaderContext(t *testing.T) {
	info := makeTestInfo(t)
	info.NumberProcessors = 2
	backend := NewDmpBackend(&info)

	for _, regs := range backend.perCPURegisters {
		base.WriteU64(regs, amd64.OffsetRip, 0xfffff800cccc0000)
	}

	backend.selectCrashProcessor()
	if backend.currentProcessor != 0 {
		t.Errorf("current = %d", backend.currentProcessor)
	}
	if backend.HeaderContextIsEmpty() {
		t.Error("header context reads as empty")
	}
	data, err := backend.ReadRegisters()
	if err != nil {
		t.Fatal(err)
	}
	m := backend.RegisterMap()
	if rip, err := m.ReadU64("rip", data); err != nil || rip != info.Context.InstructionPointer() {
		t.Errorf("rip = %#x %v", rip, err)
	}
	rax, raxErr := m.ReadU64("rax", data)
	want, wantOK := info.Context.Read("rax")
	if (raxErr == nil) != wantOK || rax != want {
		t.Errorf("rax = %#x %v, want %#x %v", rax, raxErr, want, wantOK)
	}
	if cr3, err := m.ReadU64("cr3", data); err != nil || cr3 != info.DirectoryTableBase {
		t.Errorf("cr3 = %#x %v", cr3, err)
	}
}

// A processor the dump captured no context for has no registers to read,
// rather than zeroes; one with a context reads as before.
func TestAProcessorWithoutAContextHasNoRegisters(t *testing.T) {
	info := makeTestInfo(t)
	info.NumberProcessors = 2
	backend := NewDmpBackend(&info)
	if _, err := backend.ReadRegisters(); err != nil {
		t.Errorf("processor 0: %v", err)
	}
	if err := backend.SetCurrentThread("p1.2"); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.ReadRegisters(); err == nil {
		t.Error("processor 1 has registers")
	}
}

func TestTriageMemReadWithinBlock(t *testing.T) {
	data := make([]byte, 0x4000)
	for i := range 0x100 {
		data[0x3000+i] = byte(i)
	}

	blocks := []TriageBlock{{Address: 0xfffff80000001000, Offset: 0x3000, Size: 0x100}}

	info := makeTestInfo(t)
	info.IsTriage = true

	mem := newTriageForTest(data, blocks, info)

	buf := make([]byte, 4)
	if err := mem.ReadPhysical(0xfffff80000001010, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, []byte{0x10, 0x11, 0x12, 0x13}) {
		t.Errorf("buf = %x", buf)
	}

	if mem.ReadPhysical(0xfffff80000001100, make([]byte, 1)) == nil {
		t.Error("read past the block succeeded")
	}
}

func TestTriageOverlappingBlocksFallback(t *testing.T) {
	data := make([]byte, 0x8000)
	for i := range 0x3000 {
		data[0x2000+i] = 0xAA
	}
	for i := range 0x1000 {
		data[0x5000+i] = 0xBB
	}

	blocks := []TriageBlock{
		{Address: 0x1000, Offset: 0x2000, Size: 0x3000},
		{Address: 0x2000, Offset: 0x5000, Size: 0x1000},
	}

	info := makeTestInfo(t)
	info.IsTriage = true
	mem := newTriageForTest(data, blocks, info)

	buf := make([]byte, 1)
	for _, c := range []struct {
		addr uint64
		want byte
	}{{0x1500, 0xAA}, {0x2500, 0xBB}, {0x3100, 0xAA}} {
		if err := mem.ReadPhysical(base.PhysAddr(c.addr), buf); err != nil || buf[0] != c.want {
			t.Errorf("read %#x = %#x %v, want %#x", c.addr, buf[0], err, c.want)
		}
	}

	if mem.ReadPhysical(0x4100, buf) == nil {
		t.Error("read past every block succeeded")
	}
}

// Not a port: SetProcessorContexts seats each PRCB context, keeps in the
// register map only the slots past the CONTEXT that some processor was
// given (and the page-table roots), and selects the processor whose
// context matches the header's.
func TestSetProcessorContextsSelectsTheCrashProcessorAndTrimsTheMap(t *testing.T) {
	info := makeTestInfo(t)
	info.NumberProcessors = 2
	backend := NewDmpBackend(&info)

	other := make([]byte, amd64.ContextSize)
	setRipRsp(other, 0xfffff800aaaa0000, 0xfffff800bbbb0000)
	crashing := slices.Clone(info.Context.Bytes()[:amd64.ContextSize])
	backend.SetProcessorContexts(
		[][]byte{other, crashing},
		[][]SpecialRegister{{{"cr0", 0x8005_0033}}, nil},
		[]string{"processor 3: PRCB unreadable"},
	)

	if backend.CurrentProcessor() != 1 {
		t.Errorf("current = %d", backend.CurrentProcessor())
	}
	m := backend.RegisterMap()
	for _, name := range []string{"rip", "cr0", "cr3"} {
		if _, ok := m.Info(name); !ok {
			t.Errorf("%s left the map", name)
		}
	}
	if _, ok := m.Info("cr2"); ok {
		t.Error("cr2, given for no processor, stayed in the map")
	}
	regs, err := backend.ProcessorRegisters(0)
	if err != nil {
		t.Fatal(err)
	}
	if cr0, err := m.ReadU64("cr0", regs); err != nil || cr0 != 0x8005_0033 {
		t.Errorf("cr0 = %#x %v", cr0, err)
	}
	if notices := backend.TakeNotices(); !slices.Equal(notices, []string{"processor 3: PRCB unreadable"}) {
		t.Errorf("notices = %v", notices)
	}
}

package unwind

import (
	"encoding/binary"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	archunwind "github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

func TestLookupRuntimeFunctionResolvesAcrossALargeSortedTable(t *testing.T) {
	var funcs []amd64.RUNTIME_FUNCTION
	for i := range uint32(64) {
		funcs = append(funcs, amd64.RUNTIME_FUNCTION{BeginAddress: i * 0x100, EndAddress: i*0x100 + 0x40, UnwindData: i})
	}
	entry := func(index int) (amd64.RUNTIME_FUNCTION, bool) {
		if index < 0 || index >= len(funcs) {
			return amd64.RUNTIME_FUNCTION{}, false
		}
		return funcs[index], true
	}
	lookup := func(rva uint32) (uint32, bool) {
		function, result := lookupRuntimeFunction(len(funcs), entry, rva)
		switch result {
		case lookupFound:
			return function.BeginAddress, true
		case lookupMissing:
			return 0, false
		}
		t.Fatalf("table is fully readable")
		return 0, false
	}
	for _, c := range []struct {
		rva   uint32
		begin uint32
		found bool
	}{
		{0x0, 0x0, true},
		{0x310, 0x300, true},
		{0x3f00, 0x3f00, true},
		{0x350, 0, false},
		{0x10000, 0, false},
	} {
		if begin, found := lookup(c.rva); begin != c.begin || found != c.found {
			t.Errorf("lookup(%#x) = %#x, %v; want %#x, %v", c.rva, begin, found, c.begin, c.found)
		}
	}

	// An entry the search cannot read is reported, not treated as a leaf.
	unreadable := func(int) (amd64.RUNTIME_FUNCTION, bool) { return amd64.RUNTIME_FUNCTION{}, false }
	if _, result := lookupRuntimeFunction(len(funcs), unreadable, 0x310); result != lookupUnreadable {
		t.Errorf("unreadable table: result = %v", result)
	}
}

// imageWithFunctions is a PE32+ image whose exception directory, in .rdata
// at 0x2000, holds functions (sorted), with unwind placed at its RVAs.
func imageWithFunctions(functions []amd64.RUNTIME_FUNCTION, unwind map[int][]byte) *pe.PeImage {
	image := make([]byte, 0x3000)
	put := func(at int, bytes []byte) { copy(image[at:], bytes) }
	u16 := func(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
	u32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
	peAt, opt := 0x80, 0x98
	put(0, []byte("MZ"))
	put(0x3c, u32(uint32(peAt)))
	put(peAt, []byte("PE\x00\x00"))
	put(peAt+4, u16(0x8664))
	put(peAt+6, u16(2))
	put(peAt+20, u16(240))
	put(opt, u16(0x20b))
	put(opt+32, u32(0x1000))
	put(opt+36, u32(0x200))
	put(opt+56, u32(0x3000))
	put(opt+60, u32(0x1000))
	put(opt+108, u32(16))
	// The exception directory, data directory entry 3.
	put(opt+112+3*8, u32(0x2000))
	put(opt+112+3*8+4, u32(uint32(len(functions)*amd64.RUNTIME_FUNCTION_SIZE)))
	for index, section := range []struct {
		name string
		va   uint32
	}{{".text\x00\x00\x00", 0x1000}, {".rdata\x00\x00", 0x2000}} {
		header := opt + 240 + 40*index
		put(header, []byte(section.name))
		put(header+8, u32(0x1000))
		put(header+12, u32(section.va))
		put(header+16, u32(0x1000))
		put(header+20, u32(section.va))
	}
	for index, function := range functions {
		at := 0x2000 + index*amd64.RUNTIME_FUNCTION_SIZE
		put(at, u32(function.BeginAddress))
		put(at+4, u32(function.EndAddress))
		put(at+8, u32(function.UnwindData))
	}
	for at, bytes := range unwind {
		put(at, bytes)
	}
	return pe.CompleteImage(image)
}

// A split-off fragment is named after the function at the end of its
// chain, a chain of two included; an entry without a chain is its own
// function; code no entry covers has none.
func TestAChainedFragmentBelongsToTheLastFunctionOfItsChain(t *testing.T) {
	function := func(begin, end, unwind uint32) amd64.RUNTIME_FUNCTION {
		return amd64.RUNTIME_FUNCTION{BeginAddress: begin, EndAddress: end, UnwindData: unwind}
	}
	chainedTo := func(parent amd64.RUNTIME_FUNCTION) []byte {
		bytes := []byte{0x21, 0, 0, 0}
		for _, value := range []uint32{parent.BeginAddress, parent.EndAddress, parent.UnwindData} {
			bytes = binary.LittleEndian.AppendUint32(bytes, value)
		}
		return bytes
	}
	primary := function(0x1000, 0x1100, 0x2100)
	middle := function(0x1400, 0x1480, 0x2130)
	cold := function(0x1800, 0x1880, 0x2110)
	image := imageWithFunctions([]amd64.RUNTIME_FUNCTION{primary, middle, cold}, map[int][]byte{
		0x2100: {0x01, 0, 0, 0},
		0x2110: chainedTo(middle),
		0x2130: chainedTo(primary),
	})
	const imageBase = 0x1_4000_0000
	begin := func(rva uint64) (uint64, bool) {
		address, kind := PrimaryFunctionBegin(image, nil, imageBase, imageBase+rva)
		switch kind {
		case PrimaryFound:
			return address - imageBase, true
		case PrimaryMissing:
			return 0, false
		}
		t.Fatalf("the image is complete")
		return 0, false
	}
	for _, c := range []struct {
		rva   uint64
		begin uint64
		found bool
	}{
		{0x1840, 0x1000, true},
		{0x1410, 0x1000, true},
		{0x1050, 0x1000, true},
		{0x1200, 0, false},
	} {
		if got, found := begin(c.rva); got != c.begin || found != c.found {
			t.Errorf("begin(%#x) = %#x, %v; want %#x, %v", c.rva, got, found, c.begin, c.found)
		}
	}
}

// oneSlotStack is a stack whose only readable slot is 0x5028.
type oneSlotStack struct{}

func (oneSlotStack) StackU64(address uint64) (uint64, bool) {
	if address == 0x5028 {
		return 0x1_4000_1234, true
	}
	return 0, false
}

func (oneSlotStack) TrapFrame(uint64) (archunwind.FrameRegisters, bool) {
	return archunwind.FrameRegisters{}, false
}

// A block split off below its function, whose entry points at the
// function's (UnwindData with the low bit set), unwinds by the function's
// codes as body code: sub rsp, 0x28 undone, the return taken from above it.
func TestAnIndirectEntryUnwindsByItsFunctionsCodes(t *testing.T) {
	fragment := amd64.RUNTIME_FUNCTION{
		BeginAddress: 0x1000,
		EndAddress:   0x1040,
		// The second entry's RVA, with the indirect bit.
		UnwindData: (0x2000 + amd64.RUNTIME_FUNCTION_SIZE) | 1,
	}
	function := amd64.RUNTIME_FUNCTION{BeginAddress: 0x1100, EndAddress: 0x1200, UnwindData: 0x2100}
	// Version 1, a 4-byte prolog with one code: at 4, UWOP_ALLOC_SMALL 0x28.
	unwind := []byte{0x01, 0x04, 0x01, 0x00, 0x04, 0x42, 0x00, 0x00}
	image := imageWithFunctions([]amd64.RUNTIME_FUNCTION{fragment, function}, map[int][]byte{0x2100: unwind})
	const imageBase = 0x1_4000_0000
	found := resolveFunction(image, nil, imageBase, imageBase+0x1010)
	if found.kind != resolveFound {
		t.Fatalf("the fragment resolves to its function: %+v", found)
	}
	if found.unwindData != 0x2100 || found.begin != 0x1100 || found.end != 0x1200 {
		t.Fatalf("resolved = %+v", found)
	}

	context := archunwind.NewFrameRegisters(base.CodeMachineAmd64, imageBase+0x1010, 0x5000)
	unwound := amd64.UnwindByCodes(oneSlotStack{}, &context, image, imageBase, found.unwindData, found.begin, found.end)
	if unwound != archunwind.FrameUnwound(false) {
		t.Fatalf("unwound = %+v", unwound)
	}
	if context.PC != 0x1_4000_1234 || context.SP != 0x5030 {
		t.Errorf("(pc, sp) = (%#x, %#x)", context.PC, context.SP)
	}
}

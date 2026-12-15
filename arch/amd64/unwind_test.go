package amd64

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
)

// unwindBytes is unwind data at offset 0 of the slice.
type unwindBytes []byte

func (b unwindBytes) Read(offset, length int) ([]byte, bool) {
	if offset < 0 || length < 0 || offset+length > len(b) {
		return nil, false
	}
	return b[offset : offset+length], true
}

func TestEpilogsDecodeFromAnyPointUpToTheReturn(t *testing.T) {
	// add rsp, 0x28; pop rbx; pop r12; ret
	code := []byte{0x48, 0x83, 0xc4, 0x28, 0x5b, 0x41, 0x5c, 0xc3}
	decode := func(at int) *epilog {
		e, ok := decodeEpilog(code[at:], 0x1080+uint32(at), 0x1000, 0x1100)
		if !ok {
			return nil
		}
		return &e
	}
	for _, c := range []struct {
		at   int
		want epilog
	}{
		{0, epilog{release: epilogRelease{kind: releaseAddRsp, imm: 0x28}, pops: []int{3, 12}}},
		{5, epilog{release: epilogRelease{kind: releaseNone}, pops: []int{12}}},
		{7, epilog{release: epilogRelease{kind: releaseNone}, pops: []int{}}},
	} {
		if got := decode(c.at); got == nil || !reflect.DeepEqual(*got, c.want) {
			t.Errorf("decode(%d) = %+v, want %+v", c.at, got, c.want)
		}
	}
}

func TestAJumpEndsAnEpilogOnlyAsATailCallOutOfTheFunction(t *testing.T) {
	// lea rsp, [rbp+0x10]; pop rbp; jmp +0x100 (past the function's end)
	tailCall := []byte{0x48, 0x8d, 0x65, 0x10, 0x5d, 0xe9, 0x00, 0x01, 0, 0}
	got, ok := decodeEpilog(tailCall, 0x1010, 0x1000, 0x1100)
	want := epilog{release: epilogRelease{kind: releaseLeaRsp, base: 5, disp: 0x10}, pops: []int{5}}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("tail call = %+v, %v; want %+v", got, ok, want)
	}
	// The same pop then a jump back into the function is a loop.
	backEdge := []byte{0x5d, 0xe9, 0xf0, 0xff, 0xff, 0xff}
	if _, ok := decodeEpilog(backEdge, 0x1010, 0x1000, 0x1100); ok {
		t.Error("a back edge is no epilog")
	}
	// A jump at the pc with nothing released is not an epilog either.
	if _, ok := decodeEpilog([]byte{0xe9, 0x00, 0x10, 0, 0}, 0x1010, 0x1000, 0x1100); ok {
		t.Error("a bare jump is no epilog")
	}
	// Body code: add rsp followed by a call, or a pop followed by a move.
	if _, ok := decodeEpilog([]byte{0x48, 0x83, 0xc4, 0x28, 0xe8, 0, 0, 0, 0}, 0x1010, 0x1000, 0x1100); ok {
		t.Error("add rsp then call is no epilog")
	}
	if _, ok := decodeEpilog([]byte{0x5b, 0x48, 0x89, 0xc8}, 0x1010, 0x1000, 0x1100); ok {
		t.Error("pop then mov is no epilog")
	}
}

func TestParseUnwindInfoReadsChainedParent(t *testing.T) {
	// Version 1 with UNW_FLAG_CHAININFO (0x4), no prolog, zero codes; the
	// parent RUNTIME_FUNCTION (begin, end, unwind-data) follows the header.
	blob := unwindBytes{
		0x21, 0x00, 0x00, 0x00, // ver/flags=chaininfo, prolog, count, frame
		0x00, 0x10, 0x00, 0x00, // BeginAddress = 0x1000
		0x00, 0x11, 0x00, 0x00, // EndAddress   = 0x1100
		0x00, 0x20, 0x00, 0x00, // UnwindData   = 0x2000
	}
	info, ok := ReadUnwindInfo(blob, 0)
	if !ok {
		t.Fatal("unwind info parses")
	}
	parent := info.parent
	if parent == nil {
		t.Fatal("chained parent")
	}
	if *parent != (RUNTIME_FUNCTION{0x1000, 0x1100, 0x2000}) {
		t.Errorf("parent = %+v", *parent)
	}
}

func TestParseUnwindInfoWithoutChainFlagHasNoParent(t *testing.T) {
	// version 1, no flags, no codes
	info, ok := ReadUnwindInfo(unwindBytes{0x01, 0x00, 0x00, 0x00}, 0)
	if !ok {
		t.Fatal("unwind info parses")
	}
	if info.parent != nil {
		t.Errorf("parent = %+v", *info.parent)
	}
}

func TestSlotCountMatchesOpcodeEncoding(t *testing.T) {
	for _, c := range []struct {
		op, info uint8
		want     int
	}{
		{0, 0, 1},
		{1, 0, 2},
		{1, 1, 3},
		{4, 0, 2},
		{5, 0, 3},
		{6, 0, 1}, // UWOP_EPILOG
		{7, 0, 3}, // UWOP_SPARE_CODE
	} {
		if got := unwindSlotCount(c.op, c.info); got != c.want {
			t.Errorf("unwindSlotCount(%d, %d) = %d, want %d", c.op, c.info, got, c.want)
		}
	}
}

func TestFrameBaseUsesFrameRegisterWhenPresent(t *testing.T) {
	context := unwind.NewFrameRegisters(base.CodeMachineAmd64, 0, 0x1800)
	context.Regs[5] = unwind.Known(0x2000)
	info := &UnwindInfo{
		versionFlags:  1,
		sizeOfProlog:  0,
		frameRegister: 5,
		frameOffset:   2,
		tailOffset:    4,
	}
	if got, ok := frameBase(&context, info); !ok || got != 0x1fe0 {
		t.Errorf("frameBase = %#x, %v; want 0x1fe0", got, ok)
	}
}

func TestUnwindCodesFrameMultiSlotOperandsAndStopAtATruncatedOne(t *testing.T) {
	slot := func(codeOffset, unwindOp, opInfo uint8) unwindCodeSlot {
		return unwindCodeSlot{codeOffset: codeOffset, unwindOp: unwindOp, opInfo: opInfo, rawOpInfo: opInfo<<4 | unwindOp}
	}
	operand := func(value uint16) unwindCodeSlot {
		var bytes [2]byte
		binary.LittleEndian.PutUint16(bytes[:], value)
		low, high := bytes[0], bytes[1]
		return slot(low, high&0xf, high>>4)
	}
	codes := []unwindCodeSlot{
		// The first epilog code is a size; later ones count back from the
		// function's end, with op_info as the high byte.
		slot(0x02, UWOP_EPILOG, 1),
		slot(0x10, UWOP_EPILOG, 1),
		// A 32-bit allocation in the next two slots, low half first.
		slot(0x08, UWOP_ALLOC_LARGE, 1),
		operand(0x0000),
		operand(0x0002),
		// Its operand slot is missing.
		slot(0x04, UWOP_SAVE_NONVOL, 3),
	}
	described := describeUnwindCodes(codes)
	var slots []int
	for _, code := range described {
		slots = append(slots, code.Slot)
	}
	if !reflect.DeepEqual(slots, []int{0, 1, 2, 5}) {
		t.Fatalf("slots = %v", slots)
	}
	for index, want := range []string{"size 0x2", "end-0x110", "0x20000", "truncated"} {
		if !strings.Contains(described[index].Description, want) {
			t.Errorf("described[%d] = %q, want it to contain %q", index, described[index].Description, want)
		}
	}
}

package arm64

// Ported from the tests of ntoseye's src/arch/arm64/unwind.rs.

import (
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
)

const testSP uint64 = 0x1000

type stack map[uint64]uint64

func (s stack) StackU64(address uint64) (uint64, bool) {
	value, ok := s[address]
	return value, ok
}

func (stack) TrapFrame(uint64) (unwind.FrameRegisters, bool) {
	return unwind.FrameRegisters{}, false
}

func frame(sp, fp, lr uint64) unwind.FrameRegisters {
	context := unwind.NewFrameRegisters(base.CodeMachineArm64, 0, sp)
	context.Regs[FP] = unwind.Known(fp)
	context.Regs[LR] = unwind.Known(lr)
	return context
}

func packedTest(length, regI, cr, frameSize uint32) program {
	return packedProgram(1 | (length << 2) | (regI << 16) | (cr << 21) | (frameSize << 23))
}

// packedFrame is `stp x19, x20, [sp, #-16]!; stp x29, lr, [sp, #-48]!;
// mov x29, sp`, then the reverse in the epilog before `ret`, as packed data
// describes with RegI = 2, CR = 3, and a 64-byte frame.
func packedFrame() (program, stack) {
	return packedTest(20, 2, 3, 4), stack{
		testSP:      0xf00d,
		testSP + 8:  0xca11e4,
		testSP + 48: 0x19,
		testSP + 56: 0x20,
	}
}

var returned = Resume{Kind: ResumeReturn}

func mustUnwind(t *testing.T, p program, offset uint32, context *unwind.FrameRegisters, memory unwind.FrameMemory) Resume {
	t.Helper()
	resume, ok := p.unwind(offset, context, memory)
	if !ok {
		t.Fatalf("unwind(%#x) failed", offset)
	}
	return resume
}

func checkEq[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %#v, want %#v", what, got, want)
	}
}

var unknown = unwind.Unknown

func known(value uint64) unwind.Register { return unwind.Known(value) }

func TestPackedDataUnwindsTheWholePrologFromTheBody(t *testing.T) {
	p, s := packedFrame()
	context := frame(testSP, testSP, 0xdead)
	checkEq(t, "resume", mustUnwind(t, p, 8, &context, s), returned)
	checkEq(t, "sp", context.SP, testSP+64)
	checkEq(t, "fp", context.Regs[FP], known(0xf00d))
	checkEq(t, "lr", context.Regs[LR], known(0xca11e4))
	checkEq(t, "x19, x20", [2]unwind.Register{context.Regs[19], context.Regs[20]},
		[2]unwind.Register{known(0x19), known(0x20)})
}

// A leaf with no saved registers and a 512-byte frame: one `sub sp`, which
// must decode as alloc_m, not as the save_r19r20_x opcode that alloc_s would
// overflow into.
func TestPackedDataUnwindsA512ByteLocalFrame(t *testing.T) {
	p := packedTest(4, 0, 0, 32)
	context := frame(testSP, 0xf00d, 0xca11e4)
	checkEq(t, "resume", mustUnwind(t, p, 2, &context, stack{}), returned)
	checkEq(t, "sp", context.SP, testSP+512)
	checkEq(t, "x19, x20", [2]unwind.Register{context.Regs[19], context.Regs[20]},
		[2]unwind.Register{unknown, unknown})
}

func TestPackedDataUndoesOnlyThePrologThatRan(t *testing.T) {
	p, s := packedFrame()
	// After `stp x19, x20, [sp, #-16]!` alone: lr is still live and only
	// x19/x20 sit on the stack.
	context := frame(testSP+48, 0xf00d, 0xca11e4)
	checkEq(t, "resume", mustUnwind(t, p, 1, &context, s), returned)
	checkEq(t, "sp", context.SP, testSP+64)
	checkEq(t, "lr", context.Regs[LR], known(0xca11e4))
	checkEq(t, "fp", context.Regs[FP], known(0xf00d))
	checkEq(t, "x19", context.Regs[19], known(0x19))

	// At the first instruction nothing has been saved.
	context = frame(testSP+64, 0xf00d, 0xca11e4)
	p.unwind(0, &context, s)
	checkEq(t, "sp", context.SP, testSP+64)
	checkEq(t, "x19", context.Regs[19], unknown)
}

func TestPackedDataFinishesAPartlyRunEpilog(t *testing.T) {
	p, s := packedFrame()
	// `ldp x29, lr, [sp], #48` ran: fp and lr are restored, x19/x20 are not
	// yet.
	context := frame(testSP+48, 0xf00d, 0xca11e4)
	checkEq(t, "resume", mustUnwind(t, p, 18, &context, s), returned)
	checkEq(t, "sp", context.SP, testSP+64)
	checkEq(t, "x19", context.Regs[19], known(0x19))

	// At `ret` the frame is gone.
	context = frame(testSP+64, 0xf00d, 0xca11e4)
	p.unwind(19, &context, s)
	checkEq(t, "sp", context.SP, testSP+64)
	checkEq(t, "x19", context.Regs[19], unknown)
}

// xdataFrame: prolog `stp x19, x20, [sp, #-48]!; stp x21, x22, [sp, #16];
// stp x29, lr, [sp, #32]; add x29, sp, #32; sub sp, sp, #64`. Epilog at
// instruction 0x1b: `add sp, sp, #64; ldp x29, lr, [sp, #32];
// ldp x21, x22, [sp, #16]; ldp x19, x20, [sp], #48; ret`.
func xdataFrame() (program, stack) {
	codes := []byte{
		0x04, 0xe2, 0x04, 0x44, 0xe6, 0x26, 0xe4, 0xe3, // prolog
		0x04, 0x44, 0xe6, 0x26, 0xe4, 0xe3, 0xe3, 0xe3, // epilog
	}
	p := fullProgram(&xdata{
		length:      0x20,
		epilogCount: 1,
		scopes:      []uint32{0x1b | (8 << 22)},
		codes:       codes,
	})
	f := testSP + 64
	return p, stack{
		f:      0x19,
		f + 8:  0x20,
		f + 16: 0x21,
		f + 24: 0x22,
		f + 32: 0xf00d,
		f + 40: 0xca11e4,
	}
}

func TestXdataCodesUnwindTheBodyThroughTheFramePointer(t *testing.T) {
	p, s := xdataFrame()
	// sp is irrelevant once x29 is set: the body may have moved it.
	context := frame(0x10, testSP+64+32, 0xdead)
	checkEq(t, "resume", mustUnwind(t, p, 0x10, &context, s), returned)
	checkEq(t, "sp", context.SP, testSP+64+48)
	checkEq(t, "lr", context.Regs[LR], known(0xca11e4))
	checkEq(t, "x19..x22", [4]unwind.Register(context.Regs[19:23]),
		[4]unwind.Register{known(0x19), known(0x20), known(0x21), known(0x22)})
}

func TestXdataCodesUndoAPartialPrologWithSaveNext(t *testing.T) {
	p, s := xdataFrame()
	// Both register-pair stores ran; fp and lr are still live.
	context := frame(testSP+64, 0xf00d, 0xca11e4)
	checkEq(t, "resume", mustUnwind(t, p, 2, &context, s), returned)
	checkEq(t, "sp", context.SP, testSP+64+48)
	checkEq(t, "x22", context.Regs[22], known(0x22))
	checkEq(t, "fp", context.Regs[FP], known(0xf00d))
}

func TestXdataEpilogScopesSkipTheInstructionsAlreadyRun(t *testing.T) {
	p, s := xdataFrame()
	// `add sp` and `ldp x29, lr` ran.
	context := frame(testSP+64, 0xf00d, 0xca11e4)
	checkEq(t, "resume", mustUnwind(t, p, 0x1d, &context, s), returned)
	checkEq(t, "sp", context.SP, testSP+64+48)
	checkEq(t, "x21", context.Regs[21], known(0x21))

	// One instruction before the epilog is still the body.
	context = frame(0x10, testSP+64+32, 0xdead)
	p.unwind(0x1a, &context, s)
	checkEq(t, "lr", context.Regs[LR], known(0xca11e4))
}

func TestAMachineFrameResumesAtTheInterruptedPcAndStack(t *testing.T) {
	p := fullProgram(&xdata{
		length:         4,
		epilogInHeader: true,
		codes:          []byte{0xe9, 0xe4, 0xe3, 0xe3},
	})
	s := stack{testSP: 0x8000, testSP + 8: 0xfffff803_12345678}
	context := frame(testSP, 0, 0)
	checkEq(t, "resume", mustUnwind(t, p, 2, &context, s), Resume{Kind: ResumeInterrupted, Full: false})
	checkEq(t, "pc, sp", [2]uint64{context.PC, context.SP}, [2]uint64{0xfffff803_12345678, 0x8000})
}

func TestTheFramePointerAtABodyUndoesAllocationsMadeAfterItWasSet(t *testing.T) {
	type found struct {
		value uint64
		ok    bool
	}
	at := func(p program, sp uint64) found {
		value, ok := p.framePointerAtBody(sp)
		return found{value, ok}
	}
	// `stp x29, lr, [sp, #0x50]; add x29, sp, #0x50` ends the prolog.
	p := fullProgram(&xdata{length: 0x10, epilogInHeader: true, codes: []byte{0xe2, 0x0a, 0x4a, 0xe4}})
	checkEq(t, "add_fp", at(p, testSP), found{testSP + 0x50, true})

	// `mov x29, sp; sub sp, sp, #0x20`: the body's sp is 0x20 below x29.
	p = fullProgram(&xdata{length: 0x10, epilogInHeader: true, codes: []byte{0x02, 0xe1, 0x81, 0xe4}})
	checkEq(t, "set_fp", at(p, testSP), found{testSP + 0x20, true})

	// No x29 setup before the pre-indexed save ends the search.
	p, _ = packedFrame()
	checkEq(t, "no fp", at(packedTest(20, 2, 0, 2), testSP), found{})
	checkEq(t, "packed", at(p, testSP), found{testSP, true})
}

func TestCallReturnAddressFindsTheBlToTheCallee(t *testing.T) {
	const start uint64 = 0xfffff803_b900c5b0
	var code []byte
	// A `bl` elsewhere, a `b` to the callee, then `bl SwapContext`
	// (0x2d5db instructions ahead) at +0x1c.
	for _, word := range []uint32{0x9400_0010, 0xd503_201f, 0x1402_d5e0, 0xd503_201f} {
		code = binary.LittleEndian.AppendUint32(code, word)
	}
	code = append(code, make([]byte, 12)...)
	code = binary.LittleEndian.AppendUint32(code, 0x9402_d5db)
	callee := start + 0x1c + 0x2d5db*4
	type found struct {
		value uint64
		ok    bool
	}
	call := func(code []byte, start, callee uint64) found {
		value, ok := CallReturnAddress(code, start, callee)
		return found{value, ok}
	}
	checkEq(t, "forward", call(code, start, callee), found{start + 0x20, true})
	// A backward `bl` sign-extends its displacement.
	minusFour := int32(-4)
	backward := binary.LittleEndian.AppendUint32(nil, 0x9400_0000|(0x03ff_ffff&uint32(minusFour)))
	checkEq(t, "backward", call(backward, start, start-16), found{start + 4, true})
	checkEq(t, "none", call(code, start, start+0x08), found{})
}

// Operands come from each code's fields as the format lays them out:
// offsets in 8- or 16-byte units, registers from x19 or d8, and the
// pre-indexed forms one unit further.
func TestArm64CodesDescribeTheirInstructions(t *testing.T) {
	codes := []byte{
		0x02,       // alloc_s 2
		0x87,       // save_fplr_x 7
		0xc8, 0x42, // save_regp x20, 2
		0xd4, 0x21, // save_reg_x x20, 1
		0xc1, 0x00, // alloc_m 0x100
		0xe2, 0x04, // add_fp 4
		0xe0, 0x00, 0x01, 0x00, // alloc_l 0x100
		0xe4, // end
	}
	type indexed struct {
		index int
		text  string
	}
	var described []indexed
	for _, code := range describeArm64Codes(codes, 0) {
		described = append(described, indexed{code.Index, code.Description})
	}
	expected := []indexed{
		{0, "alloc_s: sub sp, sp, #0x20"},
		{1, "save_fplr_x: stp fp, lr, [sp, #-0x40]!"},
		{2, "save_regp: stp x20, x21, [sp, #0x10]"},
		{4, "save_reg_x: str x20, [sp, #-0x10]!"},
		{6, "alloc_m: sub sp, sp, #0x1000"},
		{8, "add_fp: add fp, sp, #0x20"},
		{10, "alloc_l: sub sp, sp, #0x1000"},
		{14, "end"},
	}
	if !reflect.DeepEqual(described, expected) {
		t.Errorf("described = %#v\nwant %#v", described, expected)
	}
}

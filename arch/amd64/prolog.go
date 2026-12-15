package amd64

// Unwinding AMD64 code whose unwind data is not mapped (the Windows
// hypervisor's, without its file) by reading its functions' prologs.
// Ported from ntoseye's src/arch/amd64/prolog.rs, which decodes with
// iced-x86; this port decodes with golang.org/x/arch/x86/x86asm (see
// decodeAt for how the two are matched up).

import (
	"slices"

	"golang.org/x/arch/x86/x86asm"
)

// instruction is one decoded instruction: iced-x86's Instruction as far as
// the prolog analysis asks it.
type instruction struct {
	inst x86asm.Inst
	// ip is the instruction's address; its length is inst.Len.
	ip uint64
	// first is the instruction's first byte (a prefix, a REX, or the
	// opcode).
	first byte
	// valid is false for bytes that decode to no instruction (iced's
	// Code::INVALID).
	valid bool
}

// decodeAt decodes the instruction at code[0:], at ip. x86asm and iced-x86
// differ in how they report bytes that are no instruction: x86asm returns an
// error (or, for an opcode cut off by the end of the buffer, an instruction
// with Op 0); iced returns an INVALID instruction covering the bytes it
// read. Here such bytes are one invalid one-byte instruction, so a linear
// decode resynchronizes on the next byte.
func decodeAt(code []byte, ip uint64) instruction {
	inst, err := x86asm.Decode(code, 64)
	if err != nil || inst.Op == 0 || inst.Len == 0 {
		return instruction{inst: x86asm.Inst{Len: 1}, ip: ip, first: code[0]}
	}
	return instruction{inst: inst, ip: ip, first: code[0], valid: true}
}

// decodeAll is a linear decode of code from ip.
func decodeAll(code []byte, ip uint64) []instruction {
	var instructions []instruction
	for at := 0; at < len(code); {
		instruction := decodeAt(code[at:], ip+uint64(at))
		instructions = append(instructions, instruction)
		at += instruction.inst.Len
	}
	return instructions
}

// opcode is the instruction's first opcode byte, after its prefixes.
func (i *instruction) opcode() byte { return byte(i.inst.Opcode >> 24) }

func (i *instruction) nextIP() uint64 { return i.ip + uint64(i.inst.Len) }

func (i *instruction) arg(n int) x86asm.Arg {
	if !i.valid || n >= len(i.inst.Args) {
		return nil
	}
	return i.inst.Args[n]
}

// register is operand n when it is a register (iced's OpKind::Register).
func (i *instruction) register(n int) (x86asm.Reg, bool) {
	register, ok := i.arg(n).(x86asm.Reg)
	return register, ok
}

// memory is operand n when it is a memory operand (OpKind::Memory).
func (i *instruction) memory(n int) (x86asm.Mem, bool) {
	memory, ok := i.arg(n).(x86asm.Mem)
	return memory, ok
}

func (i *instruction) isRegister(n int, register x86asm.Reg) bool {
	r, ok := i.register(n)
	return ok && r == register
}

// nearBranchTarget is a relative branch's target.
func (i *instruction) nearBranchTarget() uint64 {
	rel, ok := i.arg(0).(x86asm.Rel)
	if !ok {
		return 0
	}
	return i.nextIP() + uint64(int64(rel))
}

func isGpr64(register x86asm.Reg) bool { return register >= x86asm.RAX && register <= x86asm.R15 }

// number is a 64-bit register's number in the encoding (rax 0 .. r15 15),
// as iced's Register::number() is.
func number(register x86asm.Reg) int { return int(register - x86asm.RAX) }

// isInt3 is iced's Code::Int3: the one-byte 0xcc.
func (i *instruction) isInt3() bool {
	return i.valid && i.inst.Op == x86asm.INT && i.opcode() == 0xcc
}

func (i *instruction) isNop() bool { return i.valid && i.inst.Op == x86asm.NOP }

// isPushR64 is Code::Push_r64: push of a 64-bit register by 50+r.
func (i *instruction) isPushR64() bool {
	register, ok := i.register(0)
	return i.valid && i.inst.Op == x86asm.PUSH && i.opcode()&0xf8 == 0x50 && ok && isGpr64(register)
}

// isPopR64 is Code::Pop_r64: pop into a 64-bit register by 58+r.
func (i *instruction) isPopR64() bool {
	register, ok := i.register(0)
	return i.valid && i.inst.Op == x86asm.POP && i.opcode()&0xf8 == 0x58 && ok && isGpr64(register)
}

// isCallRel32 is Code::Call_rel32_64.
func (i *instruction) isCallRel32() bool {
	_, rel := i.arg(0).(x86asm.Rel)
	return i.valid && i.inst.Op == x86asm.CALL && i.opcode() == 0xe8 && rel
}

// isJmpRm64 is Code::Jmp_rm64: an indirect near jump through a register or
// memory.
func (i *instruction) isJmpRm64() bool {
	if !i.valid || i.inst.Op != x86asm.JMP || i.opcode() != 0xff {
		return false
	}
	if register, ok := i.register(0); ok {
		return isGpr64(register)
	}
	_, ok := i.memory(0)
	return ok && i.inst.DataSize != 16
}

// isConditionalBranch is FlowControl::ConditionalBranch.
func (i *instruction) isConditionalBranch() bool {
	if !i.valid {
		return false
	}
	switch i.inst.Op {
	case x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE, x86asm.JE, x86asm.JG, x86asm.JGE, x86asm.JL,
		x86asm.JLE, x86asm.JNE, x86asm.JNO, x86asm.JNP, x86asm.JNS, x86asm.JO, x86asm.JP, x86asm.JS,
		x86asm.JCXZ, x86asm.JECXZ, x86asm.JRCXZ, x86asm.LOOP, x86asm.LOOPE, x86asm.LOOPNE:
		return true
	}
	return false
}

// isReturn is FlowControl::Return.
func (i *instruction) isReturn() bool {
	if !i.valid {
		return false
	}
	switch i.inst.Op {
	case x86asm.RET, x86asm.LRET, x86asm.IRET, x86asm.IRETD, x86asm.IRETQ, x86asm.SYSRET, x86asm.SYSEXIT:
		return true
	}
	return false
}

// FunctionStarts are RVAs where functions likely begin in bytes (an image
// laid out by RVA), within the executable code ranges, sorted and
// deduplicated: in a linear decode of the code, the targets of its direct
// calls, and the 4-byte-aligned code after padding of two or more int3s (and
// any NOPs among them), which the compiler puts between functions, so
// functions only ever called indirectly are found too. The decode keeps an
// e8 byte inside another instruction from passing for a call, and the cc
// bytes of an immediate (0xcccccccccccccccd) for padding. A lone int3
// follows a call that does not return, inside its function. Padding after
// an indirect jmp without REX.W aligns a switch's cases, inside its function
// too: the x64 epilog rules make a jump that leaves a function (a tail call)
// carry REX.W.
func FunctionStarts(bytes []byte, code [][2]uint32) []uint32 {
	inside := func(rva uint64) bool {
		for _, r := range code {
			if uint64(r[0]) <= rva && rva < uint64(r[1]) {
				return true
			}
		}
		return false
	}
	var starts []uint32
	for _, r := range code {
		start, end := int(r[0]), min(int(r[1]), len(bytes))
		if start > end {
			continue
		}
		window := bytes[start:end]
		int3s, afterSwitch := 0, false
		for at := 0; at < len(window); {
			in := decodeAt(window[at:], uint64(start+at))
			at += in.inst.Len
			ip := in.ip
			if in.isInt3() {
				int3s++
				continue
			}
			if int3s > 0 && in.isNop() {
				continue
			}
			if int3s >= 2 && ip%4 == 0 && !afterSwitch {
				starts = append(starts, uint32(ip))
			}
			if in.isCallRel32() && inside(in.nearBranchTarget()) {
				starts = append(starts, uint32(in.nearBranchTarget()))
			}
			int3s = 0
			afterSwitch = in.isJmpRm64() && !(in.first >= 0x48 && in.first <= 0x4f)
		}
	}
	slices.Sort(starts)
	return slices.Compact(starts)
}

// SavedRegister is a register a prolog pushed: its unwind register number
// and its offset from the current RSP.
type SavedRegister struct {
	Register int
	Offset   uint32
}

// PrologFrame is what a function's prolog has done by some point: how far
// it moved RSP down (Size, bytes), and where it pushed each register.
type PrologFrame struct {
	Size  uint32
	Saved []SavedRegister
}

// PROLOG_BYTES is how much of a function's code, from its start,
// AnalyzeProlog needs: a frame further in is past the prolog, which ends
// well before this.
const PROLOG_BYTES = 0x100

// AnalyzeProlog emulates the prolog in code (a function's first bytes) up to
// offset, the frame's position in it. A prolog pushes registers (and
// pushfq), subtracts from RSP, directly or by a stack probe (mov eax, size;
// call __chkstk; sub rsp, rax), copies RSP (mov rax, rsp; mov rbp, rsp; lea
// rbp, [rsp+n]), and stores registers of any width through RSP or a copy of
// it (argument homes and saves), none of which moves RSP. The first other
// instruction ends the prolog: the body runs on the frame it set up.
// ok=false when the body moves RSP to another stack before the frame's
// position, as assembly that switches stacks does.
//
// Before the frame begins, a shrink-wrapped function tests its arguments
// and branches to a return that needs no frame (test rcx, rcx; je out);
// the prolog follows the fall-through when the branch jumps past the frame's
// position, or over a ret to code that sets up the frame. ok=false for any
// other branch there, which may lead to the frame by a path that sets up
// another.
func AnalyzeProlog(code []byte, offset int) (PrologFrame, bool) {
	code = code[:min(offset, len(code))]
	instructions := decodeAll(code, 0)
	size := uint32(0)
	type push struct {
		register int
		depth    uint32
	}
	var pushes []push
	// Registers holding RSP plus a constant, which stores in the prolog
	// address the stack by.
	copies := []x86asm.Reg{x86asm.RSP}
	// The size a stack probe allocates: mov eax, size before the call to
	// __chkstk and the sub rsp, rax after it.
	probe, probing := uint32(0), false
	index := 0
prolog:
	for index < len(instructions) {
		in := &instructions[index]
		var next *instruction
		if index+1 < len(instructions) {
			next = &instructions[index+1]
		}
		rspOperand := in.isRegister(0, x86asm.RSP)
		op := in.inst.Op
		switch {
		case in.isPushR64():
			size += 8
			register, _ := in.register(0)
			pushes = append(pushes, push{number(register), size})
		// pushfq; pop reg reads the flags, in the body.
		case in.valid && op == x86asm.PUSHFQ && !(next != nil && next.isPopR64()):
			size += 8
		case in.valid && op == x86asm.SUB && (in.opcode() == 0x83 || in.opcode() == 0x81) &&
			rspOperand && isImm(in.arg(1)):
			imm := int64(in.arg(1).(x86asm.Imm))
			if imm < 0 || imm > 0xffff_ffff {
				break prolog
			}
			size += uint32(imm)
		case in.valid && op == x86asm.MOV && in.opcode() == 0xb8 &&
			in.isRegister(0, x86asm.EAX) && isImm(in.arg(1)):
			probe, probing = uint32(in.arg(1).(x86asm.Imm)), true
		case in.isCallRel32() && probing:
		case in.valid && op == x86asm.SUB && (in.opcode() == 0x2b || in.opcode() == 0x29) &&
			rspOperand && in.isRegister(1, x86asm.RAX):
			if !probing {
				break prolog
			}
			size += probe
			probe, probing = 0, false
		case in.valid && op == x86asm.MOV && (in.opcode() == 0x8b || in.opcode() == 0x89) &&
			isRegisterArg(in.arg(0)) && in.isRegister(1, x86asm.RSP):
			register, _ := in.register(0)
			copies = append(copies, register)
		case in.isLeaR64() && in.addressesCopy(copies, 1):
			register, _ := in.register(0)
			copies = append(copies, register)
		case isMemoryArg(in.arg(0)) && isRegisterArg(in.arg(1)) &&
			in.addressesCopy(copies, 0) &&
			(op == x86asm.MOV || op == x86asm.MOVAPS || op == x86asm.MOVUPS || op == x86asm.MOVDQA || op == x86asm.MOVDQU):
		case size > 0:
			break prolog
		case in.valid && (op == x86asm.TEST || op == x86asm.CMP):
		case in.isConditionalBranch():
			target := in.nearBranchTarget()
			if next != nil && next.isReturn() && next.nextIP() == target {
				index++
			} else if target <= uint64(offset) {
				return PrologFrame{}, false
			}
		default:
			break prolog
		}
		index++
	}
	// The body runs on the frame the prolog set up, unless it moves RSP
	// elsewhere (a stack switch, mov rsp, rax) other than on its way out:
	// an epilog's lea rsp, [rbp+n] or mov rsp, r11 comes right before its
	// pops or its return.
	body := instructions[min(index, len(instructions)):]
	for at := range body {
		in := &body[at]
		op := in.inst.Op
		movesRsp := in.isRegister(0, x86asm.RSP) && in.valid &&
			(op == x86asm.MOV || op == x86asm.LEA || op == x86asm.AND || op == x86asm.OR || op == x86asm.XCHG)
		if movesRsp && at+1 < len(body) && !body[at+1].isPopR64() && !body[at+1].isReturn() {
			return PrologFrame{}, false
		}
	}
	saved := make([]SavedRegister, 0, len(pushes))
	for _, p := range pushes {
		saved = append(saved, SavedRegister{Register: p.register, Offset: size - p.depth})
	}
	return PrologFrame{Size: size, Saved: saved}, true
}

// isLeaR64 is Code::Lea_r64_m.
func (i *instruction) isLeaR64() bool {
	register, ok := i.register(0)
	return i.valid && i.inst.Op == x86asm.LEA && ok && isGpr64(register)
}

// addressesCopy reports whether memory operand n is addressed by one of
// copies with no index register.
func (i *instruction) addressesCopy(copies []x86asm.Reg, n int) bool {
	memory, ok := i.memory(n)
	return ok && memory.Index == 0 && slices.Contains(copies, memory.Base)
}

func isImm(arg x86asm.Arg) bool {
	_, ok := arg.(x86asm.Imm)
	return ok
}

func isRegisterArg(arg x86asm.Arg) bool {
	_, ok := arg.(x86asm.Reg)
	return ok
}

func isMemoryArg(arg x86asm.Arg) bool {
	_, ok := arg.(x86asm.Mem)
	return ok
}

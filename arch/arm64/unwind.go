package arm64

// The ARM64 exception-handling data's unwind format: packed unwind data and
// .xdata records, whose unwind codes step a frame to its caller the way the
// Windows unwinder does, partial prologs and epilogs included, and through
// the kernel's trap, machine, and context frames. Ported from ntoseye's
// src/arch/arm64/unwind.rs.

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
)

// RUNTIME_FUNCTION_SIZE is the size of an ARM64 RUNTIME_FUNCTION: begin and
// unwind-data offsets; the length is in the packed unwind data or the
// .xdata header.
const RUNTIME_FUNCTION_SIZE = 8

// StripPac strips AArch64 pointer-authentication bits (bits 63:56) from a
// return address: sign-extend the 56-bit canonical address back to 64 bits.
func StripPac(addr uint64) uint64 {
	return uint64(int64(addr<<8) >> 8)
}

// program is a function's unwind description, read out of the image:
// packed .pdata data (flags 1 and 2), a canonical prolog and epilog
// described by the entry's fields, or a full .xdata record.
type program struct {
	// packed is set for packed data, whose word is unwindData.
	packed     bool
	unwindData uint32
	full       *xdata
}

type xdata struct {
	// header is the first header word: length, version, and the X and E
	// bits.
	header uint32
	// end is where the unwind codes end: the exception handler's RVA
	// follows.
	end int
	// length is the function length in instructions.
	length         uint32
	epilogInHeader bool
	// epilogCount is, with epilogInHeader, the index of the lone epilog's
	// first unwind code; otherwise the number of epilog scopes.
	epilogCount uint32
	// scopes are the epilog scopes: the start in instructions from the
	// function's start in the low 18 bits, and the index of its first
	// unwind code in the top 10 bits.
	scopes []uint32
	codes  []byte
}

func packedProgram(unwindData uint32) program { return program{packed: true, unwindData: unwindData} }

func fullProgram(x *xdata) program { return program{full: x} }

func readProgram(image unwind.UnwindBytes, unwindData uint32) (program, bool) {
	switch unwindData & 0b11 {
	case 0:
		x, ok := readXdata(image, int(unwindData))
		if !ok {
			return program{}, false
		}
		return fullProgram(x), true
	case 1, 2:
		return packedProgram(unwindData), true
	}
	return program{}, false
}

// UnwindData is a function's ARM64 unwind data: the packed form a .pdata
// entry holds, or the .xdata record it points to.
type UnwindData struct {
	program program
}

// ReadUnwindData is the unwind data a .pdata entry's unwind-data word
// gives: packed data, or the RVA of an .xdata record in image. ok=false when
// the record cannot be read, or the word has a reserved form.
func ReadUnwindData(image unwind.UnwindBytes, unwindData uint32) (*UnwindData, bool) {
	p, ok := readProgram(image, unwindData)
	if !ok {
		return nil, false
	}
	return &UnwindData{p}, true
}

// Step steps context toward the caller of a frame stopped offset bytes into
// the function: undo the part of the prolog that has run, or finish the
// part of an epilog that has not. ok=false when the stack cannot be read or
// a code is not supported.
func (u *UnwindData) Step(offset uint32, context *unwind.FrameRegisters, memory unwind.FrameMemory) (Resume, bool) {
	return u.program.unwind(offset/4, context, memory)
}

// SetsFramePointer reports whether the prolog makes x29 the frame pointer.
func (u *UnwindData) SetsFramePointer() bool { return u.program.setsFramePointer() }

// FramePointerAtBody is x29 in the function's body when sp there is sp;
// ok=false when the prolog does not set x29.
func (u *UnwindData) FramePointerAtBody(sp uint64) (uint64, bool) {
	return u.program.framePointerAtBody(sp)
}

// RuntimeFunctionAt is entry index of the ARM64 exception directory at
// pdata: the function's begin RVA and its unwind-data word. ok=false when
// it cannot be read.
func RuntimeFunctionAt(image unwind.UnwindBytes, pdata, index int) (begin, unwindData uint32, ok bool) {
	bytes, ok := image.Read(pdata+index*RUNTIME_FUNCTION_SIZE, RUNTIME_FUNCTION_SIZE)
	if !ok {
		return 0, 0, false
	}
	begin, ok1 := base.GetU32(bytes, 0)
	unwindData, ok2 := base.GetU32(bytes, 4)
	return begin, unwindData, ok1 && ok2
}

// FunctionLength is the length in bytes of the function whose .pdata entry
// holds unwindData: from the packed data, or the header of the .xdata
// record. ok=false when that header cannot be read; 0 when the word gives
// no length.
func FunctionLength(image unwind.UnwindBytes, unwindData uint32) (uint32, bool) {
	var instructions uint32
	switch unwindData & 0b11 {
	case 0:
		header, ok := image.Read(int(unwindData&^0b11), 4)
		if !ok {
			return 0, false
		}
		if word, ok := base.GetU32(header, 0); ok {
			instructions = xdataLength(word)
		}
	case 1, 2:
		instructions = packedLength(unwindData)
	}
	return instructions * 4, true
}

// packedLength is the function length, in instructions, of packed unwind
// data.
func packedLength(unwindData uint32) uint32 { return (unwindData >> 2) & 0x7ff }

// xdataLength is the function length, in instructions, an .xdata header
// gives.
func xdataLength(header uint32) uint32 { return header & 0x3ffff }

func readU32(image unwind.UnwindBytes, at int) (uint32, bool) {
	bytes, ok := image.Read(at, 4)
	if !ok {
		return 0, false
	}
	return base.GetU32(bytes, 0)
}

func readXdata(image unwind.UnwindBytes, at int) (*xdata, bool) {
	header, ok := readU32(image, at)
	if !ok {
		return nil, false
	}
	epilogCount := (header >> 22) & 0x1f
	codeWords := header >> 27
	next := at + 4
	if epilogCount == 0 && codeWords == 0 {
		extension, ok := readU32(image, next)
		if !ok {
			return nil, false
		}
		epilogCount = extension & 0xffff
		codeWords = (extension >> 16) & 0xff
		next += 4
	}
	epilogInHeader := header&(1<<21) != 0
	var scopes []uint32
	if !epilogInHeader {
		bytes, ok := image.Read(next, int(epilogCount)*4)
		if !ok {
			return nil, false
		}
		for i := 0; i+4 <= len(bytes); i += 4 {
			scopes = append(scopes, base.ReadU32(bytes, i))
		}
		next += len(bytes)
	}
	codes, ok := image.Read(next, int(codeWords)*4)
	if !ok {
		return nil, false
	}
	return &xdata{
		header:         header,
		end:            next + len(codes),
		length:         xdataLength(header),
		epilogInHeader: epilogInHeader,
		epilogCount:    epilogCount,
		scopes:         scopes,
		codes:          append([]byte(nil), codes...),
	}, true
}

func push1(codes *[]byte, code uint32) bool {
	if code > 0xff {
		return false
	}
	*codes = append(*codes, byte(code))
	return true
}

func push2(codes *[]byte, code uint32) bool {
	return push1(codes, code>>8) && push1(codes, code&0xff)
}

// pushAlloc encodes a stack allocation of up to 4080 bytes in the shortest
// code that holds it: alloc_s covers only sizes below 512, since its 5-bit
// field overflows into the save_r19r20_x opcode at 512.
func pushAlloc(codes *[]byte, size uint32) bool {
	if size < 512 {
		return push1(codes, size/16) // alloc_s
	}
	return push2(codes, 0xc000|(size/16)) // alloc_m
}

// packed are the fields of a packed .pdata entry.
type packed struct {
	flag uint32
	// length is the function length in instructions.
	length         uint32
	regF           uint32
	regI           uint32
	homesArguments bool
	cr             uint32
	frameSize      uint32
}

func newPacked(unwindData uint32) packed {
	return packed{
		flag:           unwindData & 0b11,
		length:         packedLength(unwindData),
		regF:           (unwindData >> 13) & 0b111,
		regI:           (unwindData >> 16) & 0xf,
		homesArguments: (unwindData>>20)&1 != 0,
		cr:             (unwindData >> 21) & 0b11,
		frameSize:      unwindData >> 23,
	}
}

// codes are the unwind codes of the canonical prolog and epilog the fields
// describe, in the order .xdata would list them. The epilog omits the
// prolog's argument-homing stores.
func (p packed) codes() (prolog, epilog []byte, ok bool) {
	intSize := p.regI * 8
	if p.cr == 1 {
		intSize += 8
	}
	fpSize := p.regF * 8
	if p.regF != 0 {
		fpSize += 8
	}
	var homingSize uint32
	if p.homesArguments {
		homingSize = 64
	}
	registerSave := (intSize + fpSize + homingSize + 0xf) &^ 0xf
	if p.frameSize*16 < registerSave {
		return nil, nil, false
	}
	localSize := p.frameSize*16 - registerSave
	intRegs := intSize / 8
	fpRegs := fpSize / 8
	savedRegs := registerSave / 8
	homing := p.homesArguments
	if homing && p.regI == 0 && p.regF == 0 && p.cr != 1 {
		localSize += registerSave
		homing = false
	}

	var codes []byte
	ok = true
	emit1 := func(code uint32) { ok = ok && push1(&codes, code) }
	emit2 := func(code uint32) { ok = ok && push2(&codes, code) }
	if p.cr == 2 || p.cr == 3 {
		emit1(0xe1) // set_fp
		if localSize <= 512 {
			if localSize/8 < 1 {
				return nil, nil, false
			}
			emit1(0x80 | (localSize/8 - 1)) // save_fplr_x
		} else {
			emit1(0x40) // save_fplr
		}
	}
	if (p.cr <= 1 && localSize > 0) || localSize > 512 {
		if localSize <= 4080 {
			ok = ok && pushAlloc(&codes, localSize)
		} else {
			ok = ok && pushAlloc(&codes, localSize-4080)
			emit2(0xc000 | (4080 / 16)) // alloc_m
		}
	}
	homingAt := len(codes)
	if p.regF > 0 {
		if p.regF%2 == 0 {
			// save_freg d(8 + RegF)
			emit2(0xdc00 | (p.regF << 6) | (intRegs + fpRegs - 1))
		}
		for pair := int((p.regF+1)/2) - 1; pair >= 0; pair-- {
			pair := uint32(pair)
			if pair == 0 && intSize == 0 {
				emit2(0xda00 | (savedRegs - 1)) // save_fregp_x d8
			} else {
				// save_fregp d(8 + 2 * pair)
				emit2(0xd800 | ((2 * pair) << 6) | (intRegs + 2*pair))
			}
		}
	}
	if p.cr == 1 && p.regI%2 == 0 {
		if p.regI == 0 {
			emit2(0xd400 | ((30 - 19) << 5) | (savedRegs - 1)) // save_reg_x lr
		} else {
			emit2(0xd000 | ((30 - 19) << 6) | (intRegs - 1)) // save_reg lr
		}
	}
	if p.regI > 0 {
		if p.regI%2 != 0 {
			if p.cr == 1 {
				// save_lrpair x(19 + RegI - 1), lr
				emit2(0xd600 | (((p.regI - 1) / 2) << 6) | (intRegs - 2))
				if p.regI == 1 {
					emit1(savedRegs / 2) // alloc_s
				}
			} else if p.regI == 1 {
				emit2(0xd400 | (savedRegs - 1)) // save_reg_x x19
			} else {
				// save_reg x(19 + RegI - 1)
				emit2(0xd000 | ((intRegs - 1) << 6) | (intRegs - 1))
			}
		}
		for pair := int(p.regI/2) - 1; pair >= 0; pair-- {
			pair := uint32(pair)
			if pair == 0 {
				emit2(0xcc00 | (savedRegs - 1)) // save_regp_x x19
			} else {
				// save_regp x(19 + 2 * pair)
				emit2(0xc800 | ((2 * pair) << 6) | (2 * pair))
			}
		}
	}
	if p.cr == 2 {
		emit1(0xfc) // pac_sign_lr
	}
	emit1(0xe4) // end
	if !ok {
		return nil, nil, false
	}
	epilog = append([]byte(nil), codes...)
	prolog = codes
	if homing {
		// The four `stp x0..x7` homing stores sit between the frame
		// allocation and the register saves, and only in the prolog.
		withHoming := append([]byte(nil), prolog[:homingAt]...)
		withHoming = append(withHoming, 0xe3, 0xe3, 0xe3, 0xe3)
		prolog = append(withHoming, prolog[homingAt:]...)
	}
	return prolog, epilog, true
}

// unwind undoes the part of the function's prolog that has run, or
// finishes the part of its epilog that has not, for a frame stopped offset
// instructions into the function.
func (p program) unwind(offset uint32, context *unwind.FrameRegisters, memory unwind.FrameMemory) (Resume, bool) {
	if p.packed {
		pk := newPacked(p.unwindData)
		prolog, epilog, ok := pk.codes()
		if !ok {
			return Resume{}, false
		}
		var epilogStart uint32
		if pk.length > uint32(len(epilog)) {
			epilogStart = pk.length - uint32(len(epilog))
		}
		if pk.flag == 1 && (offset < uint32(len(prolog)) || offset >= epilogStart) {
			length := sequenceLen(prolog)
			if offset < length {
				return runCodes(prolog, length-offset, context, memory)
			}
			length = sequenceLen(epilog)
			if pk.length >= length+1 {
				if start := pk.length - (length + 1); offset >= start {
					return runCodes(epilog, offset-start, context, memory)
				}
			}
		}
		return runCodes(prolog, 0, context, memory)
	}

	x := p.full
	codes := x.codes
	codeBytes := uint32(len(codes))
	if offset < codeBytes {
		length := sequenceLen(codes)
		if offset < length {
			return runCodes(codes, length-offset, context, memory)
		}
	}
	if !x.epilogInHeader {
		for _, scope := range x.scopes {
			start := scope & 0x3ffff
			index := scope >> 22
			if offset < start {
				break
			}
			if codeBytes >= index && offset-start < codeBytes-index {
				epilog := codes[index:]
				if offset <= start+sequenceLen(epilog) {
					return runCodes(epilog, offset-start, context, memory)
				}
			}
		}
	} else if int(x.epilogCount) <= len(codes) {
		epilog := codes[x.epilogCount:]
		var remaining uint32
		if x.length > offset {
			remaining = x.length - offset
		}
		if remaining <= uint32(len(epilog)) {
			length := sequenceLen(epilog) + 1
			if x.length >= length {
				if start := x.length - length; offset >= start {
					return runCodes(epilog, offset-start, context, memory)
				}
			}
		}
	}
	return runCodes(codes, 0, context, memory)
}

// setsFramePointer reports whether the prolog makes x29 the frame pointer.
func (p program) setsFramePointer() bool {
	if p.packed {
		cr := newPacked(p.unwindData).cr
		return cr == 2 || cr == 3
	}
	codes := p.full.codes
	for at := 0; at < len(codes); {
		switch op := codes[at]; op {
		case 0xe1, 0xe2:
			return true
		case 0xe4, 0xe5:
			return false
		default:
			at += codeLen(op)
		}
	}
	return false
}

// framePointerAtBody is x29 in the function's body when sp there is sp and
// the body has not moved sp: the prolog's allocations after it set x29 are
// undone to find the sp x29 was set from. ok=false when the prolog does not
// set x29.
func (p program) framePointerAtBody(sp uint64) (uint64, bool) {
	var codes []byte
	if p.packed {
		prolog, _, ok := newPacked(p.unwindData).codes()
		if !ok {
			return 0, false
		}
		codes = prolog
	} else {
		codes = p.full.codes
	}
	for at := 0; at < len(codes); {
		op := codes[at]
		second := func() (uint64, bool) {
			if at+1 >= len(codes) {
				return 0, false
			}
			return uint64(codes[at+1]), true
		}
		switch {
		case op <= 0x1f:
			sp += 16 * uint64(op&0x1f)
		case op >= 0xc0 && op <= 0xc7:
			low, ok := second()
			if !ok {
				return 0, false
			}
			sp += 16 * ((uint64(op)<<8 | low) & 0x7ff)
		case op == 0xe0:
			if at+4 > len(codes) {
				return 0, false
			}
			size := codes[at+1 : at+4]
			sp += 16 * (uint64(size[0])<<16 | uint64(size[1])<<8 | uint64(size[2]))
		case op == 0xe1:
			return sp, true
		case op == 0xe2:
			offset, ok := second()
			if !ok {
				return 0, false
			}
			return sp + 8*offset, true
		// Saves at a positive offset leave sp where it is.
		case op >= 0x40 && op <= 0x7f, op >= 0xc8 && op <= 0xcb, op >= 0xd0 && op <= 0xd3,
			op >= 0xd6 && op <= 0xd9, op == 0xdc, op == 0xdd, op == 0xe3, op == 0xfc:
		default:
			return 0, false
		}
		at += codeLen(op)
	}
	return 0, false
}

// CallReturnAddress is the return address of the first bl to callee in
// code, which starts at start.
func CallReturnAddress(code []byte, start, callee uint64) (uint64, bool) {
	for i := 0; i+4 <= len(code); i += 4 {
		pc := start + uint64(i)
		word := base.ReadU32(code, i)
		if word&0xfc00_0000 != 0x9400_0000 {
			continue
		}
		displacement := int64(int32(word<<6)>>6) * 4
		if pc+uint64(displacement) == callee {
			return pc + 4, true
		}
	}
	return 0, false
}

// ResumeKind is where an unwound frame resumes.
type ResumeKind int

const (
	// ResumeReturn: at the return address in lr: an ordinary return to the
	// caller.
	ResumeReturn ResumeKind = iota
	// ResumeInterrupted: at the pc a trap, machine, or context frame held.
	ResumeInterrupted
)

// Resume is where an unwound frame resumes (ntoseye's Resume enum). Full is
// set, for ResumeInterrupted, when the frame also held the volatile
// registers.
type Resume struct {
	Kind ResumeKind
	Full bool
}

func codeLen(op byte) int {
	switch {
	case op <= 0xbf:
		return 1
	case op <= 0xdf, op == 0xe2:
		return 2
	case op == 0xe0:
		return 4
	case op == 0xe7:
		return 3
	}
	return 1
}

// sequenceLen is the instructions the codes up to the sequence's end stand
// for. The custom frame codes describe the stack rather than an
// instruction.
func sequenceLen(codes []byte) uint32 {
	var instructions uint32
	for at := 0; at < len(codes); {
		op := codes[at]
		if op == 0xe4 || op == 0xe5 {
			break
		}
		if op&0xf8 != 0xe8 {
			instructions++
		}
		at += codeLen(op)
	}
	return instructions
}

// restore loads count registers from first at sp + 8 * pos. A negative pos
// is a pre-indexed store: the registers sit at sp, which then moves up by
// -8 * pos.
func restore(context *unwind.FrameRegisters, memory unwind.FrameMemory, first, count uint32, pos int64) bool {
	offset := uint64(max(pos, 0))
	for index := uint64(0); index < uint64(count); index++ {
		slot := uint64(first) + index
		if slot > LR {
			return false
		}
		value, ok := memory.StackU64(context.SP + 8*(offset+index))
		if !ok {
			return false
		}
		context.Regs[slot] = unwind.Known(value)
	}
	releaseSaved(context, pos, 8)
	return true
}

// releaseSaved steps over a save of registers the walk does not track (the
// FP/SIMD ones), moving sp when the store was pre-indexed.
func releaseSaved(context *unwind.FrameRegisters, pos int64, unit uint64) {
	if pos < 0 {
		context.SP += unit * uint64(-pos)
	}
}

// runCodes applies the unwind codes in codes to context, skipping the
// first skip (the instructions that have not run yet in a prolog, or
// already ran in an epilog).
func runCodes(codes []byte, skip uint32, context *unwind.FrameRegisters, memory unwind.FrameMemory) (Resume, bool) {
	at := 0
	for ; skip > 0; skip-- {
		if at >= len(codes) || codes[at] == 0xe4 {
			break
		}
		at += codeLen(codes[at])
	}

	resume := Resume{Kind: ResumeReturn}
	saveNext := uint32(2)
	for at < len(codes) {
		op := codes[at]
		length := codeLen(op)
		if at+length > len(codes) {
			break
		}
		bytes := codes[at : at+length]
		value := uint32(op)
		if length > 1 {
			value = uint32(bytes[0])<<8 | uint32(bytes[1])
		}
		small := int64(value & 0x1f)
		wide := int64(value & 0x3f)
		ok := true
		switch {
		case op <= 0x1f: // alloc_s
			context.SP += 16 * uint64(value&0x1f)
		case op <= 0x3f: // save_r19r20_x
			ok = restore(context, memory, 19, saveNext, -small)
		case op <= 0x7f: // save_fplr
			ok = restore(context, memory, 29, 2, wide)
		case op <= 0xbf: // save_fplr_x
			ok = restore(context, memory, 29, 2, -wide-1)
		case op <= 0xc7: // alloc_m
			context.SP += 16 * uint64(value&0x7ff)
		case op <= 0xcb: // save_regp
			ok = restore(context, memory, 19+((value>>6)&0xf), saveNext, wide)
		case op <= 0xcf: // save_regp_x
			ok = restore(context, memory, 19+((value>>6)&0xf), saveNext, -wide-1)
		case op <= 0xd3: // save_reg
			ok = restore(context, memory, 19+((value>>6)&0xf), 1, wide)
		case op <= 0xd5: // save_reg_x
			ok = restore(context, memory, 19+((value>>5)&0xf), 1, -small-1)
		case op <= 0xd7: // save_lrpair
			ok = restore(context, memory, 19+2*((value>>6)&0x7), 1, wide) &&
				restore(context, memory, 30, 1, wide+1)
		case op <= 0xd9, op == 0xdc, op == 0xdd: // save_fregp, save_freg
		case op <= 0xdb: // save_fregp_x
			releaseSaved(context, -wide-1, 8)
		case op == 0xde: // save_freg_x
			releaseSaved(context, -small-1, 8)
		case op == 0xe0: // alloc_l
			size := uint64(bytes[1])<<16 | uint64(bytes[2])<<8 | uint64(bytes[3])
			context.SP += 16 * size
		case op == 0xe1: // set_fp
			fp := context.Regs[FP]
			if !fp.Known {
				return Resume{}, false
			}
			context.SP = fp.Value
		case op == 0xe2: // add_fp
			fp := context.Regs[FP]
			if !fp.Known {
				return Resume{}, false
			}
			context.SP = fp.Value - 8*uint64(value&0xff)
		case op == 0xe3, op == 0xe5: // nop, end_c
		case op == 0xe4: // end
			return resume, true
		case op == 0xe6:
			// save_next widens the register save that follows it
			saveNext += 2
			at += length
			continue
		case op == 0xe7: // save_any_reg
			count := uint32(1)
			if bytes[1]&0x40 != 0 {
				count = saveNext
			}
			pos := int64(bytes[2] & 0x3f)
			if bytes[1]&0x20 != 0 {
				pos = -pos - 1
			}
			register := uint32(bytes[1] & 0x1f)
			switch bytes[2] >> 6 {
			case 0, 1:
				if count > 1 || pos < 0 {
					pos *= 2
				}
				if bytes[2]>>6 == 0 {
					ok = restore(context, memory, register, count, pos)
				} else {
					releaseSaved(context, pos, 8)
				}
			case 2:
				releaseSaved(context, pos, 16)
			default:
				return Resume{}, false
			}
		case op == 0xe8:
			// MSFT_OP_TRAP_FRAME: sp points at a KTRAP_FRAME
			frame, found := memory.TrapFrame(context.SP)
			if !found {
				return Resume{}, false
			}
			for slot, value := range frame.Regs {
				if value.Known {
					context.Regs[slot] = value
				}
			}
			context.PC = frame.PC
			context.SP = frame.SP
			resume = Resume{Kind: ResumeInterrupted, Full: true}
		case op == 0xe9:
			// MSFT_OP_MACHINE_FRAME: { sp, pc } at sp
			pc, ok1 := memory.StackU64(context.SP + 8)
			sp, ok2 := memory.StackU64(context.SP)
			if !ok1 || !ok2 {
				return Resume{}, false
			}
			context.PC = pc
			context.SP = sp
			resume = Resume{Kind: ResumeInterrupted}
		case op == 0xea:
			// MSFT_OP_CONTEXT: an ARM64 CONTEXT at sp
			frameBase := context.SP
			for index := range context.Regs {
				value, found := memory.StackU64(frameBase + uint64(OffsetX0+8*index))
				if !found {
					return Resume{}, false
				}
				context.Regs[index] = unwind.Known(value)
			}
			pc, ok1 := memory.StackU64(frameBase + OffsetPc)
			sp, ok2 := memory.StackU64(frameBase + OffsetSp)
			if !ok1 || !ok2 {
				return Resume{}, false
			}
			context.PC = pc
			context.SP = sp
			resume = Resume{Kind: ResumeInterrupted, Full: true}
		case op == 0xec:
			// MSFT_OP_CLEAR_UNWOUND_TO_CALL: resume at lr, not after a call
			lr := context.Regs[LR]
			if !lr.Known {
				return Resume{}, false
			}
			context.PC = lr.Value
			resume = Resume{Kind: ResumeInterrupted}
		case op == 0xfc: // pac_sign_lr
			if context.Regs[LR].Known {
				context.Regs[LR] = unwind.Known(StripPac(context.Regs[LR].Value))
			}
		default:
			return Resume{}, false
		}
		if !ok {
			return Resume{}, false
		}
		saveNext = 2
		at += length
	}
	return resume, true
}

// Arm64PackedUnwind is ARM64 unwind data that is packed into the .pdata
// entry (flag 1 or 2). It describes a canonical prolog, and is listed as
// the codes that it represents.
type Arm64PackedUnwind struct {
	// Flag is 1, or 2 for a function fragment without a prolog.
	Flag uint32 `json:"flag"`
	// RegF is the RegF field: the saved non-volatile floating-point
	// registers.
	RegF uint32 `json:"reg_f"`
	// RegI is the RegI field: the saved non-volatile integer registers.
	RegI uint32 `json:"reg_i"`
	// HomesArguments is whether the prolog stores the argument registers in
	// their home locations.
	HomesArguments bool `json:"homes_arguments"`
	// Cr is the CR field: whether and how the prolog saves the frame chain
	// and the link register.
	Cr uint32 `json:"cr"`
	// FrameSize is the size of the frame, in bytes.
	FrameSize uint32            `json:"frame_size"`
	Codes     []Arm64UnwindCode `json:"codes"`
}

// Form is "packed".
func (u *Arm64PackedUnwind) Form() string { return "packed" }

func (u Arm64PackedUnwind) MarshalJSON() ([]byte, error) {
	type plain Arm64PackedUnwind
	return json.Marshal(struct {
		plain
		Form string `json:"form"`
	}{plain(u), u.Form()})
}

// Arm64XdataUnwind is an ARM64 .xdata unwind record.
type Arm64XdataUnwind struct {
	Version uint32 `json:"version"`
	// ExceptionData is the X bit: exception data (a handler) follows.
	ExceptionData bool `json:"exception_data"`
	// EpilogInHeader is the E bit: the header describes a single epilog.
	EpilogInHeader bool   `json:"epilog_in_header"`
	EpilogCount    uint32 `json:"epilog_count"`
	// CodeWords is the number of 32-bit words of unwind codes.
	CodeWords    uint32             `json:"code_words"`
	EpilogScopes []Arm64EpilogScope `json:"epilog_scopes"`
	// Size is the size of the record in bytes, including the RVA of the
	// handler.
	Size    int                   `json:"size"`
	Codes   []Arm64UnwindCode     `json:"codes"`
	Handler *unwind.UnwindHandler `json:"handler"`
}

// Form is "xdata".
func (u *Arm64XdataUnwind) Form() string { return "xdata" }

func (u Arm64XdataUnwind) MarshalJSON() ([]byte, error) {
	type plain Arm64XdataUnwind
	return json.Marshal(struct {
		plain
		Form string `json:"form"`
	}{plain(u), u.Form()})
}

// Arm64EpilogScope is one ARM64 epilog scope.
type Arm64EpilogScope struct {
	// StartOffset is the start of the epilog, in bytes from the start of
	// the function.
	StartOffset uint32 `json:"start_offset"`
	// FirstCode is the index of the first unwind code of the epilog.
	FirstCode uint32 `json:"first_code"`
}

// Arm64UnwindCode is one ARM64 unwind code.
type Arm64UnwindCode struct {
	// Index is the index of its first byte in the code bytes.
	Index int `json:"index"`
	// Bytes are the code's bytes, a JSON array of numbers.
	Bytes []byte `json:"bytes"`
	// Description is its name and the prolog instruction that it
	// represents.
	Description string `json:"description"`
}

// MarshalJSON writes Bytes as an array of numbers, as ntoseye's record does,
// rather than encoding/json's base64.
func (c Arm64UnwindCode) MarshalJSON() ([]byte, error) {
	numbers := make([]uint16, len(c.Bytes))
	for i, b := range c.Bytes {
		numbers[i] = uint16(b)
	}
	return json.Marshal(struct {
		Index       int      `json:"index"`
		Bytes       []uint16 `json:"bytes"`
		Description string   `json:"description"`
	}{c.Index, numbers, c.Description})
}

// DescribeArm64Unwind is the unwind data unwindData gives, decoded for
// display (.fnent): *Arm64PackedUnwind or *Arm64XdataUnwind. symbol names an
// absolute address (the handler's); the image is at imageBase. ok=false when
// the record cannot be read or the word has a reserved form.
func DescribeArm64Unwind(image unwind.UnwindBytes, unwindData uint32, imageBase uint64,
	symbol func(uint64) string) (interface{ Form() string }, bool) {
	p, ok := readProgram(image, unwindData)
	if !ok {
		return nil, false
	}
	if p.packed {
		pk := newPacked(p.unwindData)
		codes := []Arm64UnwindCode{}
		if prolog, _, ok := pk.codes(); ok {
			codes = describeArm64Codes(prolog, 0)
		}
		return &Arm64PackedUnwind{
			Flag:           pk.flag,
			RegF:           pk.regF,
			RegI:           pk.regI,
			HomesArguments: pk.homesArguments,
			Cr:             pk.cr,
			FrameSize:      pk.frameSize * 16,
			Codes:          codes,
		}, true
	}
	x := p.full
	exceptionData := x.header&(1<<20) != 0
	var handler *unwind.UnwindHandler
	size := x.end - int(unwindData)
	if exceptionData {
		rva, ok := readU32(image, x.end)
		if !ok {
			return nil, false
		}
		if int64(x.end)+4 > 0xffff_ffff {
			return nil, false
		}
		described := unwind.NewUnwindHandler(imageBase, rva, uint32(x.end+4), symbol)
		handler = &described
		size += 4
	}
	// The last code sequence starts at the prolog's or an epilog's first
	// code; the bytes after its end pad the last word.
	lastSequence := 0
	if x.epilogInHeader {
		lastSequence = int(x.epilogCount)
	} else {
		for _, scope := range x.scopes {
			lastSequence = max(lastSequence, int(scope>>22))
		}
	}
	scopes := make([]Arm64EpilogScope, 0, len(x.scopes))
	for _, scope := range x.scopes {
		scopes = append(scopes, Arm64EpilogScope{StartOffset: (scope & 0x3ffff) * 4, FirstCode: scope >> 22})
	}
	return &Arm64XdataUnwind{
		Version:        (x.header >> 18) & 3,
		ExceptionData:  exceptionData,
		EpilogInHeader: x.epilogInHeader,
		EpilogCount:    x.epilogCount,
		CodeWords:      uint32(len(x.codes) / 4),
		EpilogScopes:   scopes,
		Codes:          describeArm64Codes(x.codes, lastSequence),
		Handler:        handler,
		Size:           size,
	}, true
}

// describeArm64Codes is each unwind code in codes, framed by its length, up
// to the end of the sequence starting at or after lastSequence: what
// follows it pads the code words.
func describeArm64Codes(codes []byte, lastSequence int) []Arm64UnwindCode {
	described := []Arm64UnwindCode{}
	for at := 0; at < len(codes); {
		op := codes[at]
		if at > lastSequence && len(described) > 0 {
			if first := described[len(described)-1].Bytes[0]; first == 0xe4 || first == 0xe5 {
				break
			}
		}
		length := codeLen(op)
		if at+length > len(codes) {
			described = append(described, Arm64UnwindCode{
				Index:       at,
				Bytes:       append([]byte(nil), codes[at:]...),
				Description: "(truncated)",
			})
			break
		}
		bytes := append([]byte(nil), codes[at:at+length]...)
		described = append(described, Arm64UnwindCode{
			Index:       at,
			Bytes:       bytes,
			Description: describeArm64Code(bytes),
		})
		at += length
	}
	return described
}

// hex is Rust's {:#x}.
func hex(value uint32) string { return "0x" + strconv.FormatUint(uint64(value), 16) }

// describeArm64Code is an unwind code's name and the prolog instruction it
// stands for, with the operand fields the Windows ARM64 unwind format gives
// it.
func describeArm64Code(bytes []byte) string {
	op := bytes[0]
	value := uint32(op)
	if len(bytes) > 1 {
		value = uint32(op)<<8 | uint32(bytes[1])
	}
	small := value & 0x1f
	wide := value & 0x3f
	x := func(shift, mask uint32) uint32 { return (value >> shift) & mask }
	switch {
	case op <= 0x1f:
		return "alloc_s: sub sp, sp, #" + hex(16*small)
	case op <= 0x3f:
		return fmt.Sprintf("save_r19r20_x: stp x19, x20, [sp, #-%s]!", hex(8*small))
	case op <= 0x7f:
		return fmt.Sprintf("save_fplr: stp fp, lr, [sp, #%s]", hex(8*wide))
	case op <= 0xbf:
		return fmt.Sprintf("save_fplr_x: stp fp, lr, [sp, #-%s]!", hex(8*(wide+1)))
	case op <= 0xc7:
		return "alloc_m: sub sp, sp, #" + hex(16*(value&0x7ff))
	case op <= 0xcb:
		r := 19 + x(6, 0xf)
		return fmt.Sprintf("save_regp: stp x%d, x%d, [sp, #%s]", r, r+1, hex(8*wide))
	case op <= 0xcf:
		r := 19 + x(6, 0xf)
		return fmt.Sprintf("save_regp_x: stp x%d, x%d, [sp, #-%s]!", r, r+1, hex(8*(wide+1)))
	case op <= 0xd3:
		return fmt.Sprintf("save_reg: str x%d, [sp, #%s]", 19+x(6, 0xf), hex(8*wide))
	case op <= 0xd5:
		return fmt.Sprintf("save_reg_x: str x%d, [sp, #-%s]!", 19+x(5, 0xf), hex(8*(small+1)))
	case op <= 0xd7:
		return fmt.Sprintf("save_lrpair: stp x%d, lr, [sp, #%s]", 19+2*x(6, 0x7), hex(8*wide))
	case op <= 0xd9:
		d := 8 + x(6, 0x7)
		return fmt.Sprintf("save_fregp: stp d%d, d%d, [sp, #%s]", d, d+1, hex(8*wide))
	case op <= 0xdb:
		d := 8 + x(6, 0x7)
		return fmt.Sprintf("save_fregp_x: stp d%d, d%d, [sp, #-%s]!", d, d+1, hex(8*(wide+1)))
	case op <= 0xdd:
		return fmt.Sprintf("save_freg: str d%d, [sp, #%s]", 8+x(6, 0x7), hex(8*wide))
	case op == 0xde:
		return fmt.Sprintf("save_freg_x: str d%d, [sp, #-%s]!", 8+x(5, 0x7), hex(8*(small+1)))
	case op == 0xe0:
		var size uint32
		for _, b := range bytes[1:] {
			size = size<<8 | uint32(b)
		}
		return "alloc_l: sub sp, sp, #" + hex(16*size)
	case op == 0xe1:
		return "set_fp: mov fp, sp"
	case op == 0xe2:
		return "add_fp: add fp, sp, #" + hex(8*(value&0xff))
	case op == 0xe3:
		return "nop"
	case op == 0xe4:
		return "end"
	case op == 0xe5:
		return "end_c"
	case op == 0xe6:
		return "save_next"
	case op == 0xe7:
		return "save_any_reg"
	case op == 0xe8:
		return "MSFT_OP_TRAP_FRAME"
	case op == 0xe9:
		return "MSFT_OP_MACHINE_FRAME"
	case op == 0xea:
		return "MSFT_OP_CONTEXT"
	case op == 0xeb:
		return "MSFT_OP_EC_CONTEXT"
	case op == 0xec:
		return "MSFT_OP_CLEAR_UNWOUND_TO_CALL"
	case op == 0xfc:
		return "pac_sign_lr"
	}
	return "reserved"
}

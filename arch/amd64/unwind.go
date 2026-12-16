package amd64

// The x64 exception-handling data's unwind format: UNWIND_INFO and its
// unwind codes, which step a frame to its caller by undoing the function's
// prolog, and the epilogs the codes leave to be recognized by their
// instructions. Ported from ntoseye's src/arch/amd64/unwind.rs.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"

	"github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
)

// MaxChainDepth caps the chained unwind entries followed per frame,
// guarding against cyclic or corrupt unwind data.
const MaxChainDepth = 32

// UNWIND_INFO flags (the high five bits of its first byte) and unwind
// operations, as winnt.h names them.
const (
	UNW_FLAG_EHANDLER  uint8 = 0x1
	UNW_FLAG_UHANDLER  uint8 = 0x2
	UNW_FLAG_CHAININFO uint8 = 0x4

	UWOP_PUSH_NONVOL     uint8 = 0
	UWOP_ALLOC_LARGE     uint8 = 1
	UWOP_ALLOC_SMALL     uint8 = 2
	UWOP_SET_FPREG       uint8 = 3
	UWOP_SAVE_NONVOL     uint8 = 4
	UWOP_SAVE_NONVOL_FAR uint8 = 5
	// UWOP_EPILOG and UWOP_SPARE_CODE are version-2 codes. They describe
	// epilog locations and don't affect prolog-based unwinding, but must be
	// counted so the code iterator stays aligned with the slot stream.
	UWOP_EPILOG          uint8 = 6
	UWOP_SPARE_CODE      uint8 = 7
	UWOP_SAVE_XMM128     uint8 = 8
	UWOP_SAVE_XMM128_FAR uint8 = 9
	UWOP_PUSH_MACHFRAME  uint8 = 10
)

// RUNTIME_FUNCTION_SIZE is the size of one .pdata entry.
const RUNTIME_FUNCTION_SIZE = 12

// RUNTIME_FUNCTION_INDIRECT is the low bit of a .pdata entry's UnwindData:
// the rest is the RVA of another entry, its function's, whose unwind data
// covers this code too (a block split off from the function, as in Windows
// 8.1's binaries).
const RUNTIME_FUNCTION_INDIRECT uint32 = 1

// RUNTIME_FUNCTION is one AMD64 .pdata entry: RVAs of the function's code
// and of its UNWIND_INFO.
type RUNTIME_FUNCTION struct {
	BeginAddress uint32
	EndAddress   uint32
	UnwindData   uint32
}

// RuntimeFunctionAt is entry index of the AMD64 exception directory at
// pdata, ok=false when it is paged out.
func RuntimeFunctionAt(image unwind.UnwindBytes, pdata, index int) (RUNTIME_FUNCTION, bool) {
	bytes, ok := image.Read(pdata+index*RUNTIME_FUNCTION_SIZE, RUNTIME_FUNCTION_SIZE)
	if !ok || len(bytes) < RUNTIME_FUNCTION_SIZE {
		return RUNTIME_FUNCTION{}, false
	}
	return RUNTIME_FUNCTION{
		BeginAddress: base.ReadU32(bytes, 0),
		EndAddress:   base.ReadU32(bytes, 4),
		UnwindData:   base.ReadU32(bytes, 8),
	}, true
}

type unwindCodeSlot struct {
	codeOffset uint8
	unwindOp   uint8
	opInfo     uint8
	rawOpInfo  uint8
}

// UnwindInfo is a parsed UNWIND_INFO.
type UnwindInfo struct {
	versionFlags  uint8
	sizeOfProlog  uint8
	frameRegister uint8
	frameOffset   uint8
	codes         []unwindCodeSlot
	// tailOffset is the image offset past the code array, where a handler
	// or parent entry is.
	tailOffset int
	// parent is present when this is a chained entry (UNW_FLAG_CHAININFO):
	// the parent RUNTIME_FUNCTION, whose unwind data the walk follows.
	parent *RUNTIME_FUNCTION
}

// unwindStep is the outcome of applying one frame's unwind codes.
type unwindStep int

const (
	// stepContinue: codes applied; keep going (pop the return address or
	// follow a chain).
	stepContinue unwindStep = iota
	// stepMachineFrame: a hardware trap/interrupt frame set rip+rsp
	// directly; the frame is complete.
	stepMachineFrame
)

// ReadUnwindInfo is the UNWIND_INFO at unwindRva in image. ok=false when any
// of it cannot be read or its codes are malformed.
func ReadUnwindInfo(image unwind.UnwindBytes, unwindRva uint32) (*UnwindInfo, bool) {
	// Every read goes through UnwindBytes.Read, so unwind data that lands
	// in a paged-out hole returns false (fall back to scan) rather than
	// being parsed as zeros and fabricating a frame.
	offset := int(unwindRva)
	header, ok := image.Read(offset, 4)
	if !ok || len(header) < 4 {
		return nil, false
	}
	versionFlags := header[0]
	countOfCodes := int(header[2])
	frameRegisterOffset := header[3]

	codesBytes, ok := image.Read(offset+4, countOfCodes*2)
	if !ok || len(codesBytes) < countOfCodes*2 {
		return nil, false
	}

	alignedCodeCount := (countOfCodes + 1) &^ 1
	tailOffset := offset + 4 + alignedCodeCount*2
	var parent *RUNTIME_FUNCTION
	if (versionFlags>>3)&UNW_FLAG_CHAININFO != 0 {
		// A chained entry is followed by the parent RUNTIME_FUNCTION.
		function, ok := RuntimeFunctionAt(image, tailOffset, 0)
		if !ok {
			return nil, false
		}
		parent = &function
	}

	codes := make([]unwindCodeSlot, 0, countOfCodes)
	for at := 0; at+2 <= len(codesBytes); at += 2 {
		codes = append(codes, unwindCodeSlot{
			codeOffset: codesBytes[at],
			unwindOp:   codesBytes[at+1] & 0x0f,
			opInfo:     codesBytes[at+1] >> 4,
			rawOpInfo:  codesBytes[at+1],
		})
	}

	return &UnwindInfo{
		versionFlags:  versionFlags,
		sizeOfProlog:  header[1],
		frameRegister: frameRegisterOffset & 0x0f,
		frameOffset:   frameRegisterOffset >> 4,
		codes:         codes,
		tailOffset:    tailOffset,
		parent:        parent,
	}, true
}

// PrologSize is the length of the function's prolog, in bytes.
func (u *UnwindInfo) PrologSize() uint32 { return uint32(u.sizeOfProlog) }

// Parent is the entry this one is chained to (UNW_FLAG_CHAININFO), whose
// unwind data applies after this one's; nil when it is not chained.
func (u *UnwindInfo) Parent() *RUNTIME_FUNCTION { return u.parent }

// FrameRegisterValue is the value of the register the function's frame is
// addressed by: its frame register, or RSP when it has none.
func (u *UnwindInfo) FrameRegisterValue(context *unwind.FrameRegisters) (uint64, bool) {
	if u.frameRegister == 0 {
		return context.SP, true
	}
	return context.Get(u.frameRegister)
}

func unwindSlotCount(unwindOp, opInfo uint8) int {
	switch unwindOp {
	case UWOP_PUSH_NONVOL, UWOP_ALLOC_SMALL, UWOP_SET_FPREG, UWOP_PUSH_MACHFRAME, UWOP_EPILOG:
		return 1
	case UWOP_ALLOC_LARGE:
		if opInfo == 0 {
			return 2
		}
		return 3
	case UWOP_SAVE_NONVOL, UWOP_SAVE_XMM128:
		return 2
	case UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128_FAR, UWOP_SPARE_CODE:
		return 3
	}
	return 0
}

func slotU16(codes []unwindCodeSlot, index int) (uint16, bool) {
	if index < 0 || index >= len(codes) {
		return 0, false
	}
	slot := codes[index]
	return uint16(slot.codeOffset) | uint16(slot.rawOpInfo)<<8, true
}

// UnwindByCodes steps context to its caller by the unwind data of its
// function (begin..end, whose UNWIND_INFO is at unwindData), its chained
// parents' included.
func UnwindByCodes(memory unwind.FrameMemory, context *unwind.FrameRegisters, image unwind.UnwindBytes,
	baseAddress uint64, unwindData, begin, end uint32) unwind.Unwound {
	// Walk the function and any chained parents. Only the primary
	// function's codes are gated on the prolog progress at rip; chained
	// parents already ran their prologs in full, so all of their codes
	// apply.
	rva := uint32(context.PC - baseAddress)
	// Wrapping, as Windows computes it: a fragment placed below its
	// function (see RUNTIME_FUNCTION_INDIRECT) is never in the prolog.
	ripOffset := rva - begin
	primary := true

	for range MaxChainDepth {
		unwindInfo, ok := ReadUnwindInfo(image, unwindData)
		if !ok {
			return unwind.Stopped
		}

		inProlog := primary && ripOffset < uint32(unwindInfo.sizeOfProlog)
		if primary && !inProlog {
			code, ok := image.Read(int(rva), 32)
			if !ok {
				code, ok = image.Read(int(rva), 16)
			}
			if ok {
				if unwound, isEpilog := UnwindIfEpilog(memory, context, code, rva, begin, end); isEpilog {
					return unwound
				}
			}
		}
		step, ok := applyUnwindCodes(memory, context, unwindInfo, inProlog, ripOffset)
		if !ok {
			return unwind.Stopped
		}
		if step == stepMachineFrame {
			return unwind.FrameUnwound(true)
		}

		if unwindInfo.parent != nil {
			unwindData = unwindInfo.parent.UnwindData
			primary = false
			continue
		}
		returnAddress, ok := memory.StackU64(context.SP)
		if !ok {
			return unwind.Stopped
		}
		context.PC = returnAddress
		context.SP = saturatingAdd(context.SP, 8)
		return unwind.FrameUnwound(false)
	}

	// Chain too deep or cyclic (corrupt unwind data); let the scan take
	// over.
	return unwind.Stopped
}

// applyUnwindCodes applies one frame's unwind codes to context, undoing the
// prolog. It returns stepMachineFrame if a trap/interrupt frame redirected
// rip+rsp (frame done), stepContinue otherwise, or ok=false on malformed
// codes.
func applyUnwindCodes(memory unwind.FrameMemory, context *unwind.FrameRegisters, unwindInfo *UnwindInfo,
	inProlog bool, ripOffset uint32) (unwindStep, bool) {
	originalContext := *context
	index := 0
	for index < len(unwindInfo.codes) {
		slot := unwindInfo.codes[index]
		slotsUsed := unwindSlotCount(slot.unwindOp, slot.opInfo)
		if slotsUsed == 0 || index+slotsUsed > len(unwindInfo.codes) {
			return 0, false
		}
		executed := !inProlog || uint32(slot.codeOffset) <= ripOffset
		if executed {
			step, ok := applyUnwindCode(memory, context, &originalContext, unwindInfo, index)
			if !ok {
				return 0, false
			}
			if step == stepMachineFrame {
				return stepMachineFrame, true
			}
		}
		index += slotsUsed
	}
	return stepContinue, true
}

func applyUnwindCode(memory unwind.FrameMemory, context, originalContext *unwind.FrameRegisters,
	unwindInfo *UnwindInfo, index int) (unwindStep, bool) {
	slot := unwindInfo.codes[index]
	switch slot.unwindOp {
	case UWOP_PUSH_NONVOL:
		saved, ok := memory.StackU64(context.SP)
		if !ok {
			return 0, false
		}
		context.Set(slot.opInfo, saved)
		context.SP = saturatingAdd(context.SP, 8)
	case UWOP_ALLOC_SMALL:
		context.SP = saturatingAdd(context.SP, max((uint64(slot.opInfo)+1)*8, 8))
	case UWOP_ALLOC_LARGE:
		var allocation uint64
		switch slot.opInfo {
		case 0:
			size, ok := slotU16(unwindInfo.codes, index+1)
			if !ok {
				return 0, false
			}
			allocation = uint64(size) * 8
		case 1:
			low, ok1 := slotU16(unwindInfo.codes, index+1)
			high, ok2 := slotU16(unwindInfo.codes, index+2)
			if !ok1 || !ok2 {
				return 0, false
			}
			allocation = uint64(low) | uint64(high)<<16
		default:
			return 0, false
		}
		context.SP = saturatingAdd(context.SP, allocation)
	case UWOP_SET_FPREG:
		// Re-derive RSP from the established frame pointer: the prolog set
		// fpreg = rsp + frame_offset*16, so unwinding restores RSP =
		// fpreg - frame_offset*16. This supersedes any earlier ALLOC
		// adjustment, which is the whole point of a frame pointer (the
		// fixed allocation size need not be known to unwind).
		frameBase, ok := frameBase(context, unwindInfo)
		if !ok {
			return 0, false
		}
		context.SP = frameBase
	case UWOP_EPILOG, UWOP_SPARE_CODE:
		// Version-2 epilog descriptors: they locate epilogs for the case
		// where the PC is mid-epilog. We unwind from the prolog/body, so
		// there's nothing to apply (their slots are skipped by the caller).
	case UWOP_SAVE_NONVOL, UWOP_SAVE_XMM128:
		operand, ok := slotU16(unwindInfo.codes, index+1)
		if !ok {
			return 0, false
		}
		if slot.unwindOp == UWOP_SAVE_NONVOL {
			offset := uint64(operand) * 8
			frameBase, ok := frameBase(originalContext, unwindInfo)
			if !ok {
				return 0, false
			}
			saved, ok := memory.StackU64(frameBase + offset)
			if !ok {
				return 0, false
			}
			context.Set(slot.opInfo, saved)
		}
	case UWOP_SAVE_NONVOL_FAR, UWOP_SAVE_XMM128_FAR:
		low, ok1 := slotU16(unwindInfo.codes, index+1)
		high, ok2 := slotU16(unwindInfo.codes, index+2)
		if !ok1 || !ok2 {
			return 0, false
		}
		offset := uint64(low) | uint64(high)<<16
		if slot.unwindOp == UWOP_SAVE_NONVOL_FAR {
			frameBase, ok := frameBase(originalContext, unwindInfo)
			if !ok {
				return 0, false
			}
			saved, ok := memory.StackU64(frameBase + offset)
			if !ok {
				return 0, false
			}
			context.Set(slot.opInfo, saved)
		}
	case UWOP_PUSH_MACHFRAME:
		// A hardware-pushed trap/interrupt frame in iretq layout. op_info
		// == 1 means a CPU error code sits below it, so step over that to
		// reach the record: [+0]=rip [+8]=cs [+16]=eflags [+24]=rsp
		// [+32]=ss.
		frame := context.SP
		if slot.opInfo == 1 {
			frame = saturatingAdd(context.SP, 8)
		}
		returnRip, ok := memory.StackU64(frame)
		if !ok {
			return 0, false
		}
		returnRsp, ok := memory.StackU64(saturatingAdd(frame, 24))
		if !ok {
			return 0, false
		}
		context.PC = returnRip
		context.SP = returnRsp
		context.MachineFrame = &frame
		return stepMachineFrame, true
	default:
		return 0, false
	}
	return stepContinue, true
}

func frameBase(context *unwind.FrameRegisters, unwindInfo *UnwindInfo) (uint64, bool) {
	if unwindInfo.frameRegister == 0 {
		return context.SP, true
	}
	frameRegister, ok := context.Get(unwindInfo.frameRegister)
	if !ok {
		return 0, false
	}
	offset := uint64(unwindInfo.frameOffset) * 16
	if frameRegister < offset {
		return 0, false
	}
	return frameRegister - offset, true
}

func saturatingAdd(a, b uint64) uint64 {
	if sum := a + b; sum >= a {
		return sum
	}
	return ^uint64(0)
}

// epilogReleaseKind is how an epilog starts to release the frame before its
// pops.
type epilogReleaseKind int

const (
	// releaseNone: already at the pops (or the return).
	releaseNone epilogReleaseKind = iota
	// releaseAddRsp: add rsp, imm.
	releaseAddRsp
	// releaseLeaRsp: lea rsp, [base + disp], restoring a frame-pointer
	// frame.
	releaseLeaRsp
)

type epilogRelease struct {
	kind epilogReleaseKind
	// imm of add rsp.
	imm uint32
	// base register number and disp of lea rsp.
	base int
	disp int32
}

// epilog is the rest of an x64 epilog starting at the current instruction,
// in the only shape the Windows ABI allows: an optional add rsp / lea rsp,
// 8-byte register pops, then a return or a tail-call jump. Unwind codes
// describe the prolog, so a pc inside an epilog has already undone part of
// what they would undo again; the unwinder runs the remaining epilog
// instead, as RtlVirtualUnwind does.
type epilog struct {
	release epilogRelease
	// pops are the registers popped, in order, by unwind register number.
	pops []int
}

// decodeEpilog decodes the epilog at code (at codeRva) of the function
// [functionBegin, functionEnd); ok=false when it is not one.
func decodeEpilog(code []byte, codeRva, functionBegin, functionEnd uint32) (epilog, bool) {
	at := 0
	release := epilogRelease{kind: releaseNone}
	switch {
	case len(code) >= 4 && code[0] == 0x48 && code[1] == 0x83 && code[2] == 0xc4:
		at = 4
		release = epilogRelease{kind: releaseAddRsp, imm: uint32(code[3])}
	case len(code) >= 7 && code[0] == 0x48 && code[1] == 0x81 && code[2] == 0xc4:
		at = 7
		release = epilogRelease{kind: releaseAddRsp, imm: binary.LittleEndian.Uint32(code[3:7])}
	case len(code) >= 3 && (code[0] == 0x48 || code[0] == 0x49) && code[1] == 0x8d && code[2]&0x38 == 0x20:
		rex, modrm, rest := code[0], code[2], code[3:]
		baseRegister := int(modrm & 7)
		if rex == 0x49 {
			baseRegister += 8
		}
		// rsp/r12 bases need a SIB byte, which an epilog never uses.
		if modrm&7 == 4 {
			return epilog{}, false
		}
		switch {
		case modrm>>6 == 1 && len(rest) >= 1:
			at = 4
			release = epilogRelease{kind: releaseLeaRsp, base: baseRegister, disp: int32(int8(rest[0]))}
		case modrm>>6 == 2 && len(rest) >= 4:
			at = 7
			release = epilogRelease{kind: releaseLeaRsp, base: baseRegister, disp: int32(binary.LittleEndian.Uint32(rest[:4]))}
		default:
			return epilog{}, false
		}
	}
	pops := []int{}
	for {
		// A jump ends an epilog only as a tail call: after the frame is
		// released, and (when direct) to somewhere outside this function.
		// A bare jump at the pc is ordinary control flow.
		tailCall := release.kind != releaseNone || len(pops) > 0
		if at > len(code) {
			return epilog{}, false
		}
		rest := code[at:]
		switch {
		case len(rest) >= 1 && rest[0] >= 0x58 && rest[0] <= 0x5f:
			pops = append(pops, int(rest[0]-0x58))
			at++
		case len(rest) >= 2 && rest[0] == 0x41 && rest[1] >= 0x58 && rest[1] <= 0x5f:
			pops = append(pops, int(rest[1]-0x58)+8)
			at += 2
		case len(rest) >= 1 && rest[0] == 0xc3,
			len(rest) >= 3 && rest[0] == 0xc2,
			len(rest) >= 2 && rest[0] == 0xf3 && rest[1] == 0xc3:
			return epilog{release: release, pops: pops}, true
		case len(rest) >= 5 && rest[0] == 0xe9 && tailCall:
			next := uint64(codeRva) + uint64(at) + 5
			if next > 0xffff_ffff {
				return epilog{}, false
			}
			target := uint32(next) + binary.LittleEndian.Uint32(rest[1:5])
			if target >= functionBegin && target < functionEnd {
				return epilog{}, false
			}
			return epilog{release: release, pops: pops}, true
		case tailCall && (len(rest) >= 3 && rest[0] == 0x48 && rest[1] == 0xff && rest[2] == 0x25 ||
			len(rest) >= 2 && rest[0] == 0xff && rest[1] == 0x25):
			return epilog{release: release, pops: pops}, true
		default:
			return epilog{}, false
		}
	}
}

// UnwindIfEpilog runs the rest of the epilog at rva (code, its bytes from
// there) of the function [functionBegin, functionEnd) against context,
// stepping to the caller; isEpilog=false when the code is not one.
func UnwindIfEpilog(memory unwind.FrameMemory, context *unwind.FrameRegisters, code []byte, rva,
	functionBegin, functionEnd uint32) (unwound unwind.Unwound, isEpilog bool) {
	decoded, ok := decodeEpilog(code, rva, functionBegin, functionEnd)
	if !ok {
		return unwind.Stopped, false
	}
	return unwindEpilog(memory, context, &decoded), true
}

// unwindEpilog runs the remainder of e against context: release the frame,
// restore the popped registers, and return to the caller.
func unwindEpilog(memory unwind.FrameMemory, context *unwind.FrameRegisters, e *epilog) unwind.Unwound {
	var rsp uint64
	switch e.release.kind {
	case releaseNone:
		rsp = context.SP
	case releaseAddRsp:
		rsp = context.SP + uint64(e.release.imm)
	case releaseLeaRsp:
		baseRegister := context.Regs[e.release.base]
		if !baseRegister.Known {
			return unwind.Stopped
		}
		rsp = baseRegister.Value + uint64(int64(e.release.disp))
	}
	for _, register := range e.pops {
		value, ok := memory.StackU64(rsp)
		if !ok {
			return unwind.Stopped
		}
		context.Regs[register] = unwind.Known(value)
		rsp += 8
	}
	returnAddress, ok := memory.StackU64(rsp)
	if !ok {
		return unwind.Stopped
	}
	context.PC = returnAddress
	context.SP = rsp + 8
	return unwind.FrameUnwound(false)
}

// Amd64UnwindInfo is an AMD64 UNWIND_INFO, decoded for display (.fnent).
type Amd64UnwindInfo struct {
	Version uint8 `json:"version"`
	// Flags are the UNW_FLAG_* bits.
	Flags uint8 `json:"flags"`
	// PrologSize is the size of the prolog, in bytes.
	PrologSize uint8 `json:"prolog_size"`
	// CodeCount is the number of unwind-code slots.
	CodeCount uint8 `json:"code_count"`
	// FrameRegister is the frame pointer register, if the function sets
	// one up.
	FrameRegister *string `json:"frame_register"`
	// FrameOffset is the frame pointer's offset from the stack pointer, in
	// bytes.
	FrameOffset uint32 `json:"frame_offset"`
	// Size is the size of the structure in bytes, covering the header, the
	// codes, and the handler RVA or the chained entry, but not the
	// handler's data.
	Size  int               `json:"size"`
	Codes []Amd64UnwindCode `json:"codes"`
	// Handler is the exception or termination handler, for
	// UNW_FLAG_EHANDLER or UNW_FLAG_UHANDLER.
	Handler *unwind.UnwindHandler `json:"handler"`
}

// Form is "amd64".
func (i *Amd64UnwindInfo) Form() string { return "amd64" }

func (i Amd64UnwindInfo) MarshalJSON() ([]byte, error) {
	type plain Amd64UnwindInfo
	return json.Marshal(struct {
		plain
		Form string `json:"form"`
	}{plain(i), i.Form()})
}

// Amd64UnwindCode is one AMD64 unwind code.
type Amd64UnwindCode struct {
	// Slot is the index of the first slot of the code.
	Slot int `json:"slot"`
	// CodeOffset is the prolog offset of the end of the instruction that
	// the code undoes.
	CodeOffset uint8 `json:"code_offset"`
	// Op is the UWOP_* operation.
	Op uint8 `json:"op"`
	// OpInfo is the info nibble of the operation.
	OpInfo uint8 `json:"op_info"`
	// Description is the operation and its operands, for example
	// "UWOP_SAVE_NONVOL rbx at +0x30".
	Description string `json:"description"`
}

// DescribeUnwindInfo is the UNWIND_INFO at rva, and the parent entry it
// chains to (nil when none); ok=false when any of it is unreadable. symbol
// names an absolute address (the handler's).
func DescribeUnwindInfo(image unwind.UnwindBytes, rva uint32, imageBase uint64,
	symbol func(uint64) string) (*Amd64UnwindInfo, *RUNTIME_FUNCTION, bool) {
	parsed, ok := ReadUnwindInfo(image, rva)
	if !ok {
		return nil, nil, false
	}
	flags := parsed.versionFlags >> 3
	tailOffset := parsed.tailOffset
	size := tailOffset - int(rva)
	var handler *unwind.UnwindHandler
	if parsed.parent != nil {
		size += RUNTIME_FUNCTION_SIZE
	} else if flags&(UNW_FLAG_EHANDLER|UNW_FLAG_UHANDLER) != 0 {
		bytes, ok := image.Read(tailOffset, 4)
		if !ok || len(bytes) < 4 {
			return nil, nil, false
		}
		handlerRva := base.ReadU32(bytes, 0)
		dataRva := tailOffset + 4
		if dataRva < 0 || int64(dataRva) > 0xffff_ffff {
			return nil, nil, false
		}
		described := unwind.NewUnwindHandler(imageBase, handlerRva, uint32(dataRva), symbol)
		handler = &described
		size += 4
	}
	if len(parsed.codes) > 0xff {
		return nil, nil, false
	}
	var frameRegister *string
	if parsed.frameRegister != 0 {
		name := EncodedRegisters[parsed.frameRegister]
		frameRegister = &name
	}
	info := &Amd64UnwindInfo{
		Version:       parsed.versionFlags & 0x7,
		Flags:         flags,
		PrologSize:    parsed.sizeOfProlog,
		CodeCount:     uint8(len(parsed.codes)),
		FrameRegister: frameRegister,
		FrameOffset:   uint32(parsed.frameOffset) * 16,
		Codes:         describeUnwindCodes(parsed.codes),
		Handler:       handler,
		Size:          size,
	}
	return info, parsed.parent, true
}

// describeUnwindCodes is each unwind code with its operands, as the
// unwinder reads them. A code whose operation is unknown or whose operand
// slots run past the array ends the list with a note, since the slots after
// it cannot be framed.
func describeUnwindCodes(codes []unwindCodeSlot) []Amd64UnwindCode {
	register := func(number uint8) string { return EncodedRegisters[number&0xf] }
	u32At := func(index int) (uint32, bool) {
		low, ok1 := slotU16(codes, index)
		high, ok2 := slotU16(codes, index+1)
		return uint32(low) | uint32(high)<<16, ok1 && ok2
	}
	described := []Amd64UnwindCode{}
	firstEpilog := true
	index := 0
	for index < len(codes) {
		code := codes[index]
		slots := unwindSlotCount(code.unwindOp, code.opInfo)
		info := code.opInfo
		description, complete := "", false
		switch {
		case slots == 0:
		case code.unwindOp == UWOP_PUSH_NONVOL:
			description, complete = "UWOP_PUSH_NONVOL "+register(info), true
		case code.unwindOp == UWOP_ALLOC_LARGE && info == 0:
			if size, ok := slotU16(codes, index+1); ok {
				description, complete = fmt.Sprintf("UWOP_ALLOC_LARGE %#x", uint32(size)*8), true
			}
		case code.unwindOp == UWOP_ALLOC_LARGE:
			if size, ok := u32At(index + 1); ok {
				description, complete = fmt.Sprintf("UWOP_ALLOC_LARGE %#x", size), true
			}
		case code.unwindOp == UWOP_ALLOC_SMALL:
			description, complete = fmt.Sprintf("UWOP_ALLOC_SMALL %#x", uint32(info)*8+8), true
		case code.unwindOp == UWOP_SET_FPREG:
			description, complete = "UWOP_SET_FPREG", true
		case code.unwindOp == UWOP_SAVE_NONVOL:
			if offset, ok := slotU16(codes, index+1); ok {
				description, complete = fmt.Sprintf("UWOP_SAVE_NONVOL %s at +%#x", register(info), uint32(offset)*8), true
			}
		case code.unwindOp == UWOP_SAVE_NONVOL_FAR:
			if offset, ok := u32At(index + 1); ok {
				description, complete = fmt.Sprintf("UWOP_SAVE_NONVOL_FAR %s at +%#x", register(info), offset), true
			}
		// The first epilog code gives the epilog size, and whether one ends
		// the function; each later one an epilog's distance from the
		// function's end (zero is padding).
		case code.unwindOp == UWOP_EPILOG && firstEpilog:
			firstEpilog = false
			atEnd := ""
			if info&1 != 0 {
				atEnd = ", one at the end"
			}
			description, complete = fmt.Sprintf("UWOP_EPILOG size %#x%s", code.codeOffset, atEnd), true
		case code.unwindOp == UWOP_EPILOG:
			description, complete = fmt.Sprintf("UWOP_EPILOG at end-%#x", uint16(code.codeOffset)|uint16(info)<<8), true
		case code.unwindOp == UWOP_SPARE_CODE:
			description, complete = "UWOP_SPARE_CODE", true
		case code.unwindOp == UWOP_SAVE_XMM128:
			if offset, ok := slotU16(codes, index+1); ok {
				description, complete = fmt.Sprintf("UWOP_SAVE_XMM128 xmm%d at +%#x", info, uint32(offset)*16), true
			}
		case code.unwindOp == UWOP_SAVE_XMM128_FAR:
			if offset, ok := u32At(index + 1); ok {
				description, complete = fmt.Sprintf("UWOP_SAVE_XMM128_FAR xmm%d at +%#x", info, offset), true
			}
		case code.unwindOp == UWOP_PUSH_MACHFRAME && info == 1:
			description, complete = "UWOP_PUSH_MACHFRAME with error code", true
		case code.unwindOp == UWOP_PUSH_MACHFRAME:
			description, complete = "UWOP_PUSH_MACHFRAME", true
		}
		if !complete {
			description = fmt.Sprintf("unknown or truncated code (op %d); later codes not decoded", code.unwindOp)
		}
		described = append(described, Amd64UnwindCode{
			Slot:        index,
			CodeOffset:  code.codeOffset,
			Op:          code.unwindOp,
			OpInfo:      info,
			Description: description,
		})
		if !complete {
			break
		}
		index += slots
	}
	return described
}

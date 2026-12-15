// Package unwind is what stepping a frame of Windows code to its caller
// needs, whatever the architecture: the registers a walk tracks, what one
// step concludes, and the reads an unwinder makes, of a function's unwind
// data and of the stack. Each architecture's unwind formats, which the
// Windows ABI defines per architecture, are in its own package
// (arch/amd64's unwind.go).
//
// Ported from ntoseye's src/arch/unwind.rs. Go cannot have the import cycle
// Rust's module tree allows (arch -> arch/amd64 -> arch/unwind -> arch), so
// this package names no arch.Arch: a FrameRegisters says its instruction set
// with a base.CodeMachine, and the encoding facts it needs (which number is
// the stack pointer) are kept here. Turning register names into a
// FrameRegisters (ntoseye's from_lookup / named_values) lives in nt/unwind,
// which may import arch.
package unwind

import "github.com/jc-lab/go-minidump-parser/base"

// RegisterSlots are the register slots a walk tracks: the most any
// architecture numbers (AMD64 16, ARM64 x0-x30).
const RegisterSlots = 31

// amd64EncodedSP is RSP's number in the AMD64 register encoding.
const amd64EncodedSP = 4

// EncodedSP is the stack pointer's number in machine's register encoding,
// when it has one there (AMD64's rsp is 4; ARM64's sp is no x register).
func EncodedSP(machine base.CodeMachine) (uint8, bool) {
	if machine == base.CodeMachineAmd64 {
		return amd64EncodedSP, true
	}
	return 0, false
}

// Register is a register value a walk may or may not know: Rust's
// Option<u64>.
type Register struct {
	Value uint64
	Known bool
}

// Known is a known register value.
func Known(value uint64) Register { return Register{Value: value, Known: true} }

// Unknown is a register value the walk does not know.
var Unknown = Register{}

// FrameRegisters are a frame's registers during a walk. Regs is indexed by
// architectural number, in the architecture's encoded-register order: x64
// encoding order or ARM64 x0-x30.
type FrameRegisters struct {
	// Machine is the instruction set whose registers these are, which
	// numbers Regs (ntoseye: arch).
	Machine base.CodeMachine
	PC      uint64
	SP      uint64
	// Regs are the integer registers by the architecture's encoding.
	Regs [RegisterSlots]Register
	// AfterCall is set when PC is a return address rather than where the
	// frame was stopped or interrupted.
	AfterCall bool
	// MachineFrame is the hardware-pushed machine frame the last unwind
	// step crossed to reach this frame (AMD64 UWOP_PUSH_MACHFRAME): this
	// frame was interrupted there rather than called. nil when none.
	MachineFrame *uint64
}

// NewFrameRegisters is a context with only its pc and sp known.
func NewFrameRegisters(machine base.CodeMachine, pc, sp uint64) FrameRegisters {
	return FrameRegisters{Machine: machine, PC: pc, SP: sp}
}

// Get is an integer register by its encoding number; the stack pointer's
// number, where the encoding has one, is SP.
func (f *FrameRegisters) Get(register uint8) (uint64, bool) {
	if sp, ok := EncodedSP(f.Machine); ok && register == sp {
		return f.SP, true
	}
	if int(register) >= len(f.Regs) {
		return 0, false
	}
	slot := f.Regs[register]
	return slot.Value, slot.Known
}

// Set sets an integer register by its encoding number (and SP, for the
// stack pointer's number).
func (f *FrameRegisters) Set(register uint8, value uint64) {
	if sp, ok := EncodedSP(f.Machine); ok && register == sp {
		f.SP = value
	}
	if int(register) < len(f.Regs) {
		f.Regs[register] = Known(value)
	}
}

// UnwoundKind is how one unwind step ended.
type UnwoundKind int

const (
	// Stop: could not unwind further; the caller falls back to a stack
	// scan.
	Stop UnwoundKind = iota
	// Frame: advanced to the caller.
	Frame
	// Prolog: advanced to the caller by analyzing its function's prolog: a
	// frame of code whose unwind data is not mapped.
	Prolog
)

// Unwound is the outcome of unwinding one frame to its caller.
type Unwound struct {
	Kind UnwoundKind
	// StackSwitch is set (for Frame) when the step crossed a hardware
	// trap/interrupt frame, where sp may move to a different stack (an IST
	// or the idle stack) and so need not be greater than the previous sp.
	StackSwitch bool
}

// Stopped is Unwound{Kind: Stop}.
var Stopped = Unwound{Kind: Stop}

// FrameUnwound is a step to the caller; stackSwitch as in Unwound.
func FrameUnwound(stackSwitch bool) Unwound {
	return Unwound{Kind: Frame, StackSwitch: stackSwitch}
}

// PrologUnwound is Unwound{Kind: Prolog}.
var PrologUnwound = Unwound{Kind: Prolog}

// UnwindBytes are the bytes of an image's unwind data, at offsets from its
// base. *pe.PeImage satisfies it. Read returns ok=false when any byte of the
// range is unreadable (paged out) or out of bounds.
type UnwindBytes interface {
	Read(offset, length int) ([]byte, bool)
}

// FrameMemory is what an unwind reads besides the unwind data: the stack
// being walked.
type FrameMemory interface {
	// StackU64 is the pointer-sized value on the stack at address.
	StackU64(address uint64) (uint64, bool)
	// TrapFrame is the registers the kernel saved in the KTRAP_FRAME at
	// address, whose layout the Windows build gives. (Used by the ARM64
	// unwinder; a walk without PDB layouts answers ok=false.)
	TrapFrame(address uint64) (FrameRegisters, bool)
}

// UnwindHandler is the exception or termination handler of an unwind info.
type UnwindHandler struct {
	Address uint64 `json:"address"`
	Symbol  string `json:"symbol"`
	// Data is the start address of the language-specific data of the
	// handler.
	Data uint64 `json:"data"`
}

// NewUnwindHandler is the handler at rva of the image at imageBase, its data
// at dataRva; symbol names an absolute address.
func NewUnwindHandler(imageBase uint64, rva, dataRva uint32, symbol func(uint64) string) UnwindHandler {
	address := imageBase + uint64(rva)
	label := ""
	if symbol != nil {
		label = symbol(address)
	}
	return UnwindHandler{
		Address: address,
		Symbol:  label,
		Data:    imageBase + uint64(dataRva),
	}
}

// Note: ntoseye's `Unwind` record enum (Amd64 / Packed / Xdata) names
// arch/amd64's and arch/arm64's decoded forms, which this package cannot
// import; it is nt/unwind's Unwind interface instead, which arch/amd64's
// Amd64UnwindInfo and arch/arm64's Arm64PackedUnwind / Arm64XdataUnwind
// satisfy.

package unwind

// Emulated x64 frames on ARM64 (ARM64EC). Ported from ntoseye's
// src/nt/unwind/arm64ec.rs.
//
// In an x64 process on ARM64 Windows, x64 code (the program's own, run by
// the emulator) and ARM64EC code (the system DLLs, compiled for ARM64 but to
// the x64 calling convention) call each other on one stack. ARM64EC code
// keeps each x64 register in a fixed ARM64 one, so a frame of either kind
// unwinds from the same registers: x64 code by its x64 unwind data, ARM64EC
// code by its ARM64 unwind data.
//
// Neither kind of call leaves an emulator frame to cross. x64 code calling
// ARM64EC code enters it through an entry thunk with the x64 return address
// popped into lr, so unwinding the thunk returns into the x64 caller.
// ARM64EC code calling x64 code goes through an exit thunk whose call the
// emulator turns into an x64 call, pushing the thunk's return address, so
// unwinding the x64 callee returns into the thunk.

import (
	"slices"

	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	archunwind "github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
)

// unwindOnceEmulatedAmd64 unwinds an x64 frame of an ARM64 thread, whose
// registers are in their ARM64EC homes.
func (t *stackTracer) unwindOnceEmulatedAmd64(context *archunwind.FrameRegisters) archunwind.Unwound {
	x64 := archunwind.NewFrameRegisters(base.CodeMachineAmd64, context.PC, context.SP)
	x64.AfterCall = context.AfterCall
	for register, home := range arm64.X64InArm64 {
		if home >= 0 {
			x64.Regs[register] = context.Regs[home]
		}
	}
	unwound := t.unwindOnceAmd64(&x64)
	if unwound.Kind != archunwind.Frame {
		return unwound
	}
	for index := range archunwind.RegisterSlots {
		if arm64.ClobberedByX64Frame(index) {
			context.Regs[index] = archunwind.Unknown
		}
	}
	for register, home := range arm64.X64InArm64 {
		if home >= 0 && !slices.Contains(amd64.VolatileRegisters[:], register) {
			context.Regs[home] = x64.Regs[register]
		}
	}
	context.PC = x64.PC
	context.SP = x64.SP
	// A popped return address: the caller, x64 or an exit thunk, is
	// suspended in its call.
	context.AfterCall = !unwound.StackSwitch
	return unwound
}

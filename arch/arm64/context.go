// Package arm64 holds the ARM64 CONTEXT layout, the public ARM64_NT_CONTEXT
// (winnt.h). Ported from ntoseye's src/arch/arm64.
//
//	ContextFlags @ 0x000 (u32), Cpsr @ 0x004 (u32)
//	X[31]        @ 0x008 .. 0x0F8   (X0-X28, Fp=X29, Lr=X30)
//	Sp           @ 0x100
//	Pc           @ 0x108
//	V[32]        @ 0x110 .. 0x30F   (16 bytes each)
//	Fpcr         @ 0x310 (u32), Fpsr @ 0x314 (u32)
//	Bcr[8]       @ 0x318, Bvr[8] @ 0x338, Wcr[2] @ 0x378, Wvr[2] @ 0x380
package arm64

import "strconv"

const ContextSize = 0x390 // 912

// MaxBreakpoints and MaxWatchpoints are the hardware breakpoint and
// watchpoint register pairs a CONTEXT carries.
const (
	MaxBreakpoints = 8
	MaxWatchpoints = 2
)

// RegisterBufferSize is CONTEXT plus synthetic kernel-DTB, process-DTB, ESR,
// and FAR slots.
const RegisterBufferSize = ContextSize + 32

// ContextFlags bits.
const (
	CONTEXT_ARM64           uint32 = 0x0040_0000
	CONTEXT_CONTROL                = CONTEXT_ARM64 | 0x0000_0001
	CONTEXT_INTEGER                = CONTEXT_ARM64 | 0x0000_0002
	CONTEXT_FLOATING_POINT         = CONTEXT_ARM64 | 0x0000_0004
	CONTEXT_DEBUG_REGISTERS        = CONTEXT_ARM64 | 0x0000_0008
	CONTEXT_ARM64_X18              = CONTEXT_ARM64 | 0x0000_0010
	CONTEXT_FULL                   = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT
	CONTEXT_ALL                    = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS | CONTEXT_ARM64_X18
)

const (
	OffsetContextFlags = 0x000
	OffsetCpsr         = 0x004
	OffsetX0           = 0x008
	OffsetSp           = 0x100
	OffsetPc           = 0x108
	OffsetV0           = 0x110
	OffsetFpcr         = 0x310
	OffsetFpsr         = 0x314
	OffsetBcr0         = 0x318
	OffsetBvr0         = 0x338
	OffsetWcr0         = 0x378
	OffsetWvr0         = 0x380
)

// Synthetic control-register slots appended after CONTEXT. cr3 exposes the
// kernel root (TTBR1_EL1); ttbr0 is the process/user root.
const (
	OffsetCr3   = ContextSize
	OffsetTtbr0 = OffsetCr3 + 8
	OffsetEsr   = OffsetTtbr0 + 8
	OffsetFar   = OffsetEsr + 8
)

// LR is the encoded number of the link register (x30).
const LR = 30

// FP is the encoded number of the frame pointer (x29).
const FP = 29

// GeneralRegisters are the general registers in the order the register grid
// shows them, flags last.
var GeneralRegisters = [...]string{
	"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
	"x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
	"x28", "fp", "lr", "sp", "pc", "cpsr",
}

// EncodedRegisters are the integer registers in the order the instruction
// set numbers them (x0-x30), which is how unwind codes name them.
var EncodedRegisters = [...]string{
	"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
	"x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
	"x28", "x29", "x30",
}

// VolatileRegisterCount: x0-x17 carry arguments, results, and scratch
// values. x18 is the platform register and survives calls.
const VolatileRegisterCount = 18

// X64InArm64 is the ARM64 register each x64 register lives in during
// ARM64EC code, by x64 unwind number (rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi,
// r8-r15); -1 for rsp, which is sp.
var X64InArm64 = [16]int{8, 0, 1, 27, -1, 29, 25, 26, 2, 3, 4, 5, 19, 20, 21, 22}

// ClobberedByX64Frame reports whether an x64 frame of ARM64EC code leaves
// arm64 (an EncodedRegisters number) unknown: a register a call clobbers, or
// lr, which an x64 frame neither saves nor restores.
func ClobberedByX64Frame(arm64 int) bool {
	return (arm64 >= 0 && arm64 < VolatileRegisterCount) || arm64 == LR
}

// RegisterSynonyms are (shown, other) name pairs naming the same register.
var RegisterSynonyms = [...][2]string{{"fp", "x29"}, {"lr", "x30"}, {"cpsr", "pstate"}}

// Register is one register of the map.
type Register struct {
	Name   string
	Offset int
	Size   int
}

// Registers is the register map over a RegisterBufferSize buffer.
func Registers() []Register {
	var regs []Register
	for i := 0; i < 31; i++ {
		regs = append(regs, Register{"x" + strconv.Itoa(i), OffsetX0 + i*8, 8})
	}
	regs = append(regs,
		Register{"sp", OffsetSp, 8},
		Register{"pc", OffsetPc, 8},
		Register{"cpsr", OffsetCpsr, 4},
		// synonyms
		Register{"fp", OffsetX0 + 29*8, 8},
		Register{"lr", OffsetX0 + 30*8, 8},
		Register{"pstate", OffsetCpsr, 4},
	)
	for i := 0; i < 32; i++ {
		regs = append(regs, Register{"v" + strconv.Itoa(i), OffsetV0 + i*16, 16})
	}
	regs = append(regs, Register{"fpcr", OffsetFpcr, 4}, Register{"fpsr", OffsetFpsr, 4})
	for i := 0; i < MaxBreakpoints; i++ {
		regs = append(regs, Register{"bcr" + strconv.Itoa(i), OffsetBcr0 + i*4, 4})
	}
	for i := 0; i < MaxBreakpoints; i++ {
		regs = append(regs, Register{"bvr" + strconv.Itoa(i), OffsetBvr0 + i*8, 8})
	}
	for i := 0; i < MaxWatchpoints; i++ {
		regs = append(regs, Register{"wcr" + strconv.Itoa(i), OffsetWcr0 + i*4, 4})
	}
	for i := 0; i < MaxWatchpoints; i++ {
		regs = append(regs, Register{"wvr" + strconv.Itoa(i), OffsetWvr0 + i*8, 8})
	}
	regs = append(regs,
		Register{"cr3", OffsetCr3, 8},
		Register{"ttbr0", OffsetTtbr0, 8},
		Register{"esr", OffsetEsr, 8},
		Register{"far", OffsetFar, 8},
	)
	return regs
}

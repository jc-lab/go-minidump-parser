// Package amd64 holds the AMD64 CONTEXT layout. Layout reference: ReactOS
// sdk/include/xdk/amd64/ke.h. Ported from ntoseye's src/arch/amd64.
package amd64

import "strconv"

const ContextSize = 1232

// RegisterBufferSize is CONTEXT plus synthetic control/special-register
// slots. The descriptor limits and segment selectors occupy their own 8-byte
// slots so every synthetic value has a stable, naturally aligned offset.
const RegisterBufferSize = ContextSize + 12*8

// ContextFlags bits.
const (
	CONTEXT_AMD64           uint32 = 0x0010_0000
	CONTEXT_CONTROL                = CONTEXT_AMD64 | 0x0000_0001
	CONTEXT_INTEGER                = CONTEXT_AMD64 | 0x0000_0002
	CONTEXT_SEGMENTS               = CONTEXT_AMD64 | 0x0000_0004
	CONTEXT_FLOATING_POINT         = CONTEXT_AMD64 | 0x0000_0008
	CONTEXT_DEBUG_REGISTERS        = CONTEXT_AMD64 | 0x0000_0010
	CONTEXT_ALL                    = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS
)

const (
	OffsetContextFlags = 0x30
	OffsetMxCsr        = 0x34
	OffsetSegCs        = 0x38
	OffsetSegDs        = 0x3A
	OffsetSegEs        = 0x3C
	OffsetSegFs        = 0x3E
	OffsetSegGs        = 0x40
	OffsetSegSs        = 0x42
	OffsetEflags       = 0x44
	OffsetDr0          = 0x48
	OffsetDr1          = 0x50
	OffsetDr2          = 0x58
	OffsetDr3          = 0x60
	OffsetDr6          = 0x68
	OffsetDr7          = 0x70
	OffsetRax          = 0x78
	OffsetRcx          = 0x80
	OffsetRdx          = 0x88
	OffsetRbx          = 0x90
	OffsetRsp          = 0x98
	OffsetRbp          = 0xA0
	OffsetRsi          = 0xA8
	OffsetRdi          = 0xB0
	OffsetR8           = 0xB8
	OffsetR9           = 0xC0
	OffsetR10          = 0xC8
	OffsetR11          = 0xD0
	OffsetR12          = 0xD8
	OffsetR13          = 0xE0
	OffsetR14          = 0xE8
	OffsetR15          = 0xF0
	OffsetRip          = 0xF8
	OffsetXmm0         = 0x1A0
)

// Synthetic control-register slots appended after CONTEXT.
const (
	OffsetCr0       = ContextSize
	OffsetCr2       = OffsetCr0 + 8
	OffsetCr3       = OffsetCr2 + 8
	OffsetCr4       = OffsetCr3 + 8
	OffsetCr8       = OffsetCr4 + 8
	OffsetGdtrBase  = OffsetCr8 + 8
	OffsetGdtrLimit = OffsetGdtrBase + 8
	OffsetIdtrBase  = OffsetGdtrLimit + 8
	OffsetIdtrLimit = OffsetIdtrBase + 8
	OffsetTr        = OffsetIdtrLimit + 8
	OffsetLdtr      = OffsetTr + 8
	OffsetEfer      = OffsetLdtr + 8
)

// GeneralRegisters are the general registers in the order the register grid
// shows them, flags last.
var GeneralRegisters = [...]string{
	"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp", "rip", "r8", "r9", "r10", "r11", "r12",
	"r13", "r14", "r15", "eflags",
}

// EncodedRegisters are the integer registers in the order the instruction
// set numbers them, which is how unwind codes name them.
var EncodedRegisters = [...]string{
	"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
	"r14", "r15",
}

// CompatibilityModeCS is the code selector Windows runs a WOW64 thread's x86
// code with.
const CompatibilityModeCS uint64 = 0x23

// VolatileRegisters are the registers a call clobbers (rax, rcx, rdx,
// r8-r11), by their EncodedRegisters number.
var VolatileRegisters = [...]int{0, 1, 2, 8, 9, 10, 11}

// RegisterSynonyms are (shown, other) name pairs naming the same register.
var RegisterSynonyms = [...][2]string{{"rfl", "eflags"}}

// Register is one register of the map: its name, offset and size in the
// register buffer.
type Register struct {
	Name   string
	Offset int
	Size   int
}

// Registers is the register map over a RegisterBufferSize buffer: the
// CONTEXT's registers, then the synthetic control and descriptor-table slots
// behind it. Synonyms and vector halves are added by the arch package.
func Registers() []Register {
	regs := []Register{
		{"rax", OffsetRax, 8}, {"rbx", OffsetRbx, 8}, {"rcx", OffsetRcx, 8}, {"rdx", OffsetRdx, 8},
		{"rsi", OffsetRsi, 8}, {"rdi", OffsetRdi, 8}, {"rbp", OffsetRbp, 8}, {"rsp", OffsetRsp, 8},
		{"r8", OffsetR8, 8}, {"r9", OffsetR9, 8}, {"r10", OffsetR10, 8}, {"r11", OffsetR11, 8},
		{"r12", OffsetR12, 8}, {"r13", OffsetR13, 8}, {"r14", OffsetR14, 8}, {"r15", OffsetR15, 8},
		{"rip", OffsetRip, 8},
		// EFlags is 4 bytes in CONTEXT
		{"eflags", OffsetEflags, 4},
		{"cs", OffsetSegCs, 2}, {"ss", OffsetSegSs, 2}, {"ds", OffsetSegDs, 2},
		{"es", OffsetSegEs, 2}, {"fs", OffsetSegFs, 2}, {"gs", OffsetSegGs, 2},
		{"dr0", OffsetDr0, 8}, {"dr1", OffsetDr1, 8}, {"dr2", OffsetDr2, 8}, {"dr3", OffsetDr3, 8},
		{"dr6", OffsetDr6, 8}, {"dr7", OffsetDr7, 8},
		{"cr0", OffsetCr0, 8}, {"cr2", OffsetCr2, 8}, {"cr3", OffsetCr3, 8}, {"cr4", OffsetCr4, 8},
		{"cr8", OffsetCr8, 8},
		{"gdtr", OffsetGdtrBase, 8}, {"gdtr_base", OffsetGdtrBase, 8},
		{"gdtr_limit", OffsetGdtrLimit, 2}, {"gdtl", OffsetGdtrLimit, 2},
		{"idtr", OffsetIdtrBase, 8}, {"idtr_base", OffsetIdtrBase, 8},
		{"idtr_limit", OffsetIdtrLimit, 2}, {"idtl", OffsetIdtrLimit, 2},
		{"tr", OffsetTr, 2}, {"ldtr", OffsetLdtr, 2},
		{"efer", OffsetEfer, 8},
		{"mxcsr", OffsetMxCsr, 4},
	}
	regs = append(regs, Register{"rfl", OffsetEflags, 4})
	for i := 0; i < 16; i++ {
		offset := OffsetXmm0 + i*16
		name := "xmm" + strconv.Itoa(i)
		regs = append(regs, Register{name, offset, 16}, Register{name + "l", offset, 8}, Register{name + "h", offset + 8, 8})
	}
	return regs
}

package dmp

import (
	"github.com/jc-lab/go-minidump-parser/arch"
)

// RegisterFile is one processor's registers: its architecture's register
// buffer, the CONTEXT record then the synthetic slots behind it.
//
// Ported from ntoseye's src/arch/registers.rs (RegisterFile), which the
// arch package of this module does not have; it lives here until it does.
type RegisterFile struct {
	arch  arch.Arch
	bytes []byte
}

// RegisterFileFromContext is the registers a raw CONTEXT record holds.
func RegisterFileFromContext(a arch.Arch, record []byte) RegisterFile {
	return RegisterFile{arch: a, bytes: a.RegisterBuffer(record)}
}

// EmptyRegisterFile is a processor with no registers recorded: every one
// reads zero.
func EmptyRegisterFile(a arch.Arch) RegisterFile {
	return RegisterFileFromContext(a, nil)
}

func (r RegisterFile) Arch() arch.Arch { return r.arch }

// Bytes is the register buffer. It is the file's own: do not modify it.
func (r RegisterFile) Bytes() []byte { return r.bytes }

// Read is the register name, when the architecture has one.
func (r RegisterFile) Read(name string) (uint64, bool) {
	value, err := r.arch.RegisterMap().ReadU64(name, r.bytes)
	return value, err == nil
}

func (r RegisterFile) InstructionPointer() uint64 {
	value, _ := r.Read(r.arch.PcRegister())
	return value
}

func (r RegisterFile) StackPointer() uint64 {
	value, _ := r.Read(r.arch.SpRegister())
	return value
}

// WithKernelDtb is a copy of the buffer with the kernel page-table root set
// to dtb, as a backend serves it.
func (r RegisterFile) WithKernelDtb(dtb uint64) []byte {
	bytes := append([]byte(nil), r.bytes...)
	if err := r.arch.RegisterMap().WriteU64(kernelDtbRegister(r.arch), bytes, dtb); err != nil {
		panic("every register buffer has a kernel page-table root slot")
	}
	return bytes
}

// kernelDtbRegister is the register holding the kernel's page-table root:
// cr3 on AMD64; on ARM64 the synthetic cr3 slot holds TTBR1_EL1.
func kernelDtbRegister(arch.Arch) string { return "cr3" }

// dtbRegister is the register holding the current address space's root:
// cr3 on AMD64, ttbr0 on ARM64.
func dtbRegister(a arch.Arch) string {
	if a == arch.Arm64 {
		return "ttbr0"
	}
	return "cr3"
}

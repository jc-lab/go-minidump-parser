// Package arch is what this module knows about each CPU architecture a
// Windows target runs on. Ported from ntoseye's src/arch (the parts a dump
// reader needs: machine types, CONTEXT layouts and register maps, the
// kernel/user address split).
package arch

import (
	"strings"

	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	"github.com/jc-lab/go-minidump-parser/base"
)

// Arch is a target's CPU architecture.
type Arch int

const (
	Amd64 Arch = iota + 1
	Arm64
)

// All is every architecture, in the order kernel discovery tries them.
var All = [...]Arch{Amd64, Arm64}

const (
	IMAGE_FILE_MACHINE_I386  uint16 = 0x014c
	IMAGE_FILE_MACHINE_AMD64 uint16 = 0x8664
	IMAGE_FILE_MACHINE_ARM64 uint16 = 0xaa64
)

// MachineName is a machine type as kernel dumps and vertarget name it:
// I386, AMD64, ARM64, or Unknown.
func MachineName(machine uint16) string {
	switch machine {
	case IMAGE_FILE_MACHINE_I386:
		return "I386"
	case IMAGE_FILE_MACHINE_AMD64:
		return "AMD64"
	case IMAGE_FILE_MACHINE_ARM64:
		return "ARM64"
	}
	return "Unknown"
}

// FromMachineType is the architecture of an IMAGE_FILE_MACHINE_* value.
func FromMachineType(machine uint16) (Arch, bool) {
	for _, a := range All {
		if a.MachineType() == machine {
			return a, true
		}
	}
	return 0, false
}

func (a Arch) String() string { return a.Label() }

// MarshalText renders the architecture as its label.
func (a Arch) MarshalText() ([]byte, error) { return []byte(a.Label()), nil }

func (a Arch) Label() string {
	switch a {
	case Amd64:
		return "AMD64"
	case Arm64:
		return "ARM64"
	}
	return "unknown"
}

func (a Arch) MachineType() uint16 {
	switch a {
	case Amd64:
		return IMAGE_FILE_MACHINE_AMD64
	case Arm64:
		return IMAGE_FILE_MACHINE_ARM64
	}
	return 0
}

func (a Arch) PointerSize() uint64 { return 8 }

func (a Arch) PcRegister() string {
	if a == Arm64 {
		return "pc"
	}
	return "rip"
}

func (a Arch) SpRegister() string {
	if a == Arm64 {
		return "sp"
	}
	return "rsp"
}

func (a Arch) FrameRegister() string {
	if a == Arm64 {
		return "fp"
	}
	return "rbp"
}

// EncodedRegisters are the integer registers in instruction-set order.
func (a Arch) EncodedRegisters() []string {
	if a == Arm64 {
		return arm64.EncodedRegisters[:]
	}
	return amd64.EncodedRegisters[:]
}

// EncodedSP is the stack pointer's number in EncodedRegisters, when it has
// one there.
func (a Arch) EncodedSP() (uint8, bool) {
	if a == Amd64 {
		return 4, true
	}
	return 0, false
}

func (a Arch) CodeMachine() base.CodeMachine {
	if a == Arm64 {
		return base.CodeMachineArm64
	}
	return base.CodeMachineAmd64
}

// CompatibilityMachine is the 32-bit machine the architecture also runs
// (WOW64 x86 on AMD64), when it has one.
func (a Arch) CompatibilityMachine() (base.CodeMachine, bool) {
	if a == Amd64 {
		return base.CodeMachineX86, true
	}
	return 0, false
}

func (a Arch) ContextSize() int {
	if a == Arm64 {
		return arm64.ContextSize
	}
	return amd64.ContextSize
}

func (a Arch) RegisterBufferSize() int {
	if a == Arm64 {
		return arm64.RegisterBufferSize
	}
	return amd64.RegisterBufferSize
}

// ContextFlags describes where a CONTEXT keeps its flags and what they mean.
type ContextFlags struct {
	Offset         int
	Architecture   uint32
	Control        uint32
	Integer        uint32
	Segments       uint32
	FloatingPoint  uint32
	DebugRegisters uint32
	All            uint32
}

func (a Arch) ContextFlags() ContextFlags {
	if a == Arm64 {
		return ContextFlags{
			Offset:         arm64.OffsetContextFlags,
			Architecture:   arm64.CONTEXT_ARM64,
			Control:        arm64.CONTEXT_CONTROL,
			Integer:        arm64.CONTEXT_INTEGER,
			FloatingPoint:  arm64.CONTEXT_FLOATING_POINT,
			DebugRegisters: arm64.CONTEXT_DEBUG_REGISTERS,
			All:            arm64.CONTEXT_ALL,
		}
	}
	return ContextFlags{
		Offset:         amd64.OffsetContextFlags,
		Architecture:   amd64.CONTEXT_AMD64,
		Control:        amd64.CONTEXT_CONTROL,
		Integer:        amd64.CONTEXT_INTEGER,
		Segments:       amd64.CONTEXT_SEGMENTS,
		FloatingPoint:  amd64.CONTEXT_FLOATING_POINT,
		DebugRegisters: amd64.CONTEXT_DEBUG_REGISTERS,
		All:            amd64.CONTEXT_ALL,
	}
}

// IsKernelAddress classifies va by the architecture's address split.
func (a Arch) IsKernelAddress(va base.VirtAddr) bool {
	if a == Arm64 {
		return uint64(va)&(1<<55) != 0
	}
	return uint64(va) >= 0xffff_8000_0000_0000
}

// CanonicalHalves is the end of the user half and the start of the kernel
// half of the canonical address space.
func (a Arch) CanonicalHalves() (uint64, uint64) {
	if a == Arm64 {
		return 0x0001_0000_0000_0000, 0xffff_0000_0000_0000
	}
	return 0x0000_8000_0000_0000, 0xffff_8000_0000_0000
}

// DecodePointer is the pointer at the start of bytes, zero-extended.
func (a Arch) DecodePointer(bytes []byte) base.VirtAddr {
	size := int(a.PointerSize())
	var value [8]byte
	copy(value[:size], bytes[:size])
	return base.VirtAddr(base.ReadU64(value[:], 0))
}

// RegisterBuffer is the register buffer holding the raw CONTEXT record, as a
// dump, a minidump thread or a PRCB stores it. A short record and the
// synthetic slots past it stay zero.
func (a Arch) RegisterBuffer(record []byte) []byte {
	buffer := make([]byte, a.RegisterBufferSize())
	n := min(len(record), a.ContextSize())
	copy(buffer, record[:n])
	return buffer
}

// RegisterMap is the architecture's register map.
func (a Arch) RegisterMap() *RegisterMap {
	if a == Arm64 {
		return arm64Map
	}
	return amd64Map
}

// ContextRegisters are the registers a raw CONTEXT record records, by name:
// its own fields only (none of the synthetic slots past it), and of those
// only the groups its ContextFlags mark present.
func (a Arch) ContextRegisters(record []byte) map[string]uint64 {
	record = record[:min(len(record), a.ContextSize())]
	flags, _ := base.GetU32(record, a.ContextFlags().Offset)
	values := a.RegisterMap().ToMap(record)
	for name := range values {
		if !a.contextGroupPresent(flags, name) {
			delete(values, name)
		}
	}
	return values
}

// ContextRecords reports whether a raw CONTEXT record records register: a
// field of the record whose group its ContextFlags mark present.
func (a Arch) ContextRecords(record []byte, register string) bool {
	info, ok := a.RegisterMap().Info(register)
	within := ok && info.Offset+info.Size <= min(len(record), a.ContextSize())
	flags, _ := base.GetU32(record, a.ContextFlags().Offset)
	return within && a.contextGroupPresent(flags, register)
}

func (a Arch) contextGroupPresent(flags uint32, register string) bool {
	group, ok := a.ContextGroup(register)
	return !ok || flags&group == group
}

// ContextGroup is the ContextFlags group a register belongs to; a register
// in no group is in every record.
func (a Arch) ContextGroup(register string) (uint32, bool) {
	if a == Arm64 {
		if Numbered(register, "v") || register == "fpcr" || register == "fpsr" {
			return arm64.CONTEXT_FLOATING_POINT, true
		}
		for _, prefix := range []string{"bcr", "bvr", "wcr", "wvr"} {
			if Numbered(register, prefix) {
				return arm64.CONTEXT_DEBUG_REGISTERS, true
			}
		}
		return 0, false
	}
	switch {
	case register == "ds" || register == "es" || register == "fs" || register == "gs":
		return amd64.CONTEXT_SEGMENTS, true
	case Numbered(register, "dr"):
		return amd64.CONTEXT_DEBUG_REGISTERS, true
	case Numbered(register, "xmm") || register == "mxcsr":
		return amd64.CONTEXT_FLOATING_POINT, true
	}
	return 0, false
}

// Numbered reports whether name is prefix followed by a digit.
func Numbered(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	return ok && rest != "" && rest[0] >= '0' && rest[0] <= '9'
}

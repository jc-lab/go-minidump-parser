package base

// MaxProcessors bounds the processor count a dump header may claim.
const MaxProcessors uint16 = 2048

// PageSize is the size of a page on every architecture a Windows target
// runs on here.
const PageSize uint64 = 0x1000

// VirtAddr is a guest virtual address. Arithmetic wraps, like pointer
// arithmetic: a link a corrupt guest list handed us produces a (bogus)
// address that then fails to read, never a panic.
type VirtAddr uint64

// PhysAddr is a guest physical address.
type PhysAddr uint64

// CodeMachine is the instruction set a piece of code is written in.
type CodeMachine int

const (
	CodeMachineX86 CodeMachine = iota
	CodeMachineAmd64
	CodeMachineArm64
)

func (m CodeMachine) String() string {
	switch m {
	case CodeMachineX86:
		return "x86"
	case CodeMachineAmd64:
		return "amd64"
	case CodeMachineArm64:
		return "arm64"
	}
	return "unknown"
}

// MemoryReader reads guest virtual memory: what the unwinder, the PE image
// views and the dump backends share. A read that cannot complete returns an
// error and leaves the bytes before the fault in buf.
type MemoryReader interface {
	ReadVirtual(address VirtAddr, buf []byte) error
}

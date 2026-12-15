package dmp

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/backend/debuggerdata"
	"github.com/jc-lab/go-minidump-parser/base"
)

// DmpBackend is the processors of a crash dump: each one's register
// context, and which one bugchecked.
//
// Ported from the processor-context parts of ntoseye's DmpBackend
// (src/nt/dmp.rs). Its DebugBackend trait glue is not: capabilities, the
// refusals of register writes, breakpoints and execution control, and
// notices as Notice values (TakeNotices hands their text). The thread ids
// (p1.1 for processor 0) are ntoseye's, kept so callers can name
// processors as its sessions do.
type DmpBackend struct {
	registerMap      *arch.RegisterMap
	perCPURegisters  [][]byte
	currentProcessor int
	numberProcessors uint32
	// headerContext is the dump header's CONTEXT record (the crashing
	// CPU's), kept so the crash context can be re-seated after the PRCB
	// pass (see selectCrashProcessor).
	headerContext    RegisterFile
	debuggerDataHint *debuggerdata.DebuggerDataCandidate
	// notices are the dump-integrity and per-CPU context warnings raised
	// while opening, drained by TakeNotices.
	notices []string
}

// NewDmpBackend is the processors info describes: processor 0 holds the
// header's context, the others none until SetProcessorContexts, and each
// has the kernel page-table root set to the header's DirectoryTableBase.
func NewDmpBackend(info *DmpInfo) *DmpBackend {
	a := info.Context.Arch()
	n := int(max(info.NumberProcessors, 1))

	perCPU := make([][]byte, 0, n)
	perCPU = append(perCPU, info.Context.WithKernelDtb(info.DirectoryTableBase))
	for i := 1; i < n; i++ {
		perCPU = append(perCPU, EmptyRegisterFile(a).WithKernelDtb(info.DirectoryTableBase))
	}

	b := &DmpBackend{
		registerMap:      a.RegisterMap(),
		perCPURegisters:  perCPU,
		numberProcessors: info.NumberProcessors,
		headerContext:    info.Context,
	}
	if info.DebuggerDataBlock != nil {
		b.debuggerDataHint = &debuggerdata.DebuggerDataCandidate{
			Address: base.VirtAddr(*info.DebuggerDataBlock),
			Source:  debuggerdata.DumpHeader,
		}
	}
	if !info.TriageSignatureValid {
		b.notices = append(b.notices,
			"triage dump DGRT integrity signature mismatch; the dump may be truncated or corrupt")
	}
	return b
}

// selectCrashProcessor selects the bugchecking CPU by matching the header
// CONTEXT against the per-CPU PRCB contexts; with no match, it re-seats the
// header context on CPU 0.
func (b *DmpBackend) selectCrashProcessor() {
	// Live-system dumps (bugcheck 0x161) carry no exception context.
	if b.headerContext.InstructionPointer() == 0 {
		return
	}

	a := b.headerContext.Arch()
	read := func(regs []byte, name string) (uint64, bool) {
		value, err := a.RegisterMap().ReadU64(name, regs)
		return value, err == nil
	}
	matchesHeader := func(regs []byte) bool {
		pc, pcOK := read(regs, a.PcRegister())
		sp, spOK := read(regs, a.SpRegister())
		return pcOK && pc == b.headerContext.InstructionPointer() &&
			spOK && sp == b.headerContext.StackPointer()
	}
	if i := slices.IndexFunc(b.perCPURegisters, matchesHeader); i >= 0 {
		b.currentProcessor = i
		return
	}
	// Only the CONTEXT: the slots past it hold what the PRCB saved, which
	// the header does not carry.
	context := a.ContextSize()
	copy(b.perCPURegisters[0][:context], b.headerContext.Bytes()[:context])
	b.currentProcessor = 0
}

// HeaderContextIsEmpty reports whether the dump header's CONTEXT is empty,
// which leaves the PRCB contexts nothing to match: a live-system dump's,
// or that of a dump QEMU wrote (dump-guest-memory -w, as libvirt does on a
// guest crash), whose header holds the context the guest pre-filled.
func (b *DmpBackend) HeaderContextIsEmpty() bool {
	return b.headerContext.InstructionPointer() == 0
}

// HeaderContext is the dump header's CONTEXT record.
func (b *DmpBackend) HeaderContext() RegisterFile { return b.headerContext }

// SelectBugcheckProcessor selects processor index as the one that
// bugchecked, when the header context could not tell (see
// HeaderContextIsEmpty).
func (b *DmpBackend) SelectBugcheckProcessor(index uint16) {
	if int(index) < len(b.perCPURegisters) {
		b.currentProcessor = int(index)
	}
}

// ProcessorCount is the number of processors this dump holds a register
// context for.
func (b *DmpBackend) ProcessorCount() int { return len(b.perCPURegisters) }

// CurrentProcessor is the selected processor's index: after
// SetProcessorContexts, the one that bugchecked.
func (b *DmpBackend) CurrentProcessor() int { return b.currentProcessor }

// SpecialRegister is a register past the CONTEXT and its value.
type SpecialRegister struct {
	Name  string
	Value uint64
}

// SetProcessorContexts takes each processor's register context, by index,
// as the kernel saved it in the processor's PRCB, with warnings for those
// that could not be read, and selects the processor that bugchecked. The
// dump header holds only the crashing processor's context, and finding the
// others takes the kernel's symbols (or, in a triage dump, the
// OffsetPrcbContext its debugger data gives), so a caller reads them once
// it has located the PRCBs. A nil context keeps what the processor had.
//
// specialRegisters are each processor's registers that lie past the
// CONTEXT, which the PRCB saves apart from it. A slot past the CONTEXT
// that no processor's are given for, other than the page-table roots,
// leaves the register map, so it reads as unavailable rather than as zero.
func (b *DmpBackend) SetProcessorContexts(contexts [][]byte, specialRegisters [][]SpecialRegister, warnings []string) {
	for i, context := range contexts {
		if i >= len(b.perCPURegisters) {
			break
		}
		if context != nil {
			copy(b.perCPURegisters[i], context)
		}
	}
	var recorded []int
	for i, special := range specialRegisters {
		if i >= len(b.perCPURegisters) {
			break
		}
		for _, register := range special {
			if b.registerMap.WriteU64(register.Name, b.perCPURegisters[i], register.Value) == nil {
				if info, ok := b.registerMap.Info(register.Name); ok {
					recorded = append(recorded, info.Offset)
				}
			}
		}
	}
	a := b.headerContext.Arch()
	for _, root := range []string{kernelDtbRegister(a), dtbRegister(a)} {
		if info, ok := b.registerMap.Info(root); ok {
			recorded = append(recorded, info.Offset)
		}
	}
	var kept []arch.RegisterInfo
	for _, info := range b.registerMap.Registers() {
		if info.Offset < a.ContextSize() || slices.Contains(recorded, info.Offset) {
			kept = append(kept, info)
		}
	}
	b.registerMap = arch.NewRegisterMap(kept)
	b.notices = append(b.notices, warnings...)
	b.selectCrashProcessor()
}

// TakeNotices drains the warnings raised while opening the dump and
// reading the processors' contexts.
func (b *DmpBackend) TakeNotices() []string {
	notices := b.notices
	b.notices = nil
	return notices
}

// DebuggerDataHint is where the dump header says the debugger data block
// is, if it says.
func (b *DmpBackend) DebuggerDataHint() *debuggerdata.DebuggerDataCandidate {
	return b.debuggerDataHint
}

// RegisterMap is the map over the register buffers ReadRegisters returns.
func (b *DmpBackend) RegisterMap() *arch.RegisterMap { return b.registerMap }

// ReadRegisters is the current processor's register buffer. A processor
// the dump captured no context for keeps an empty one: its zeroes are not
// register values, so it is refused.
func (b *DmpBackend) ReadRegisters() ([]byte, error) {
	return b.ProcessorRegisters(b.currentProcessor)
}

// ProcessorRegisters is processor index's register buffer (see
// ReadRegisters).
func (b *DmpBackend) ProcessorRegisters(index int) ([]byte, error) {
	if index < 0 || index >= len(b.perCPURegisters) {
		return nil, base.DebugInfo(fmt.Sprintf("processor %d out of range (dump has %d processor(s))", index, len(b.perCPURegisters)))
	}
	registers := b.perCPURegisters[index]
	pc, err := b.registerMap.ReadU64(b.headerContext.Arch().PcRegister(), registers)
	if err == nil && pc == 0 {
		return nil, base.DebugInfo("registers are unavailable: the dump captured no context for this processor")
	}
	return slices.Clone(registers), nil
}

// ThreadList is a thread id per processor, as ntoseye's backends name
// them.
func (b *DmpBackend) ThreadList() []string {
	ids := make([]string, 0, b.numberProcessors)
	for i := range uint16(b.numberProcessors) {
		ids = append(ids, BackendThreadID(i))
	}
	return ids
}

// SetCurrentThread selects the processor threadID names.
func (b *DmpBackend) SetCurrentThread(threadID string) error {
	processor, ok := ProcessorIndexFromBackendThreadID(threadID)
	if !ok {
		return base.DebugInfo("invalid thread id: " + threadID)
	}
	if uint32(processor) >= b.numberProcessors {
		return base.DebugInfo(fmt.Sprintf("processor %d out of range (dump has %d processor(s))", processor, b.numberProcessors))
	}
	b.currentProcessor = int(processor)
	return nil
}

// StoppedThreadID is the current processor's thread id.
func (b *DmpBackend) StoppedThreadID() string {
	return BackendThreadID(uint16(b.currentProcessor))
}

// ProcessorIndexFromBackendThreadID is the zero-based processor a backend
// thread id names. Backends report one thread per processor as
// p<pid>.<tid> with a one-based hex tid. (ntoseye's
// src/backend/dbg_backend.rs.)
func ProcessorIndexFromBackendThreadID(threadID string) (uint16, bool) {
	rest, ok := strings.CutPrefix(threadID, "p")
	if !ok {
		return 0, false
	}
	_, tid, ok := strings.Cut(rest, ".")
	if !ok {
		return 0, false
	}
	value, err := strconv.ParseUint(tid, 16, 16)
	if err != nil || value == 0 {
		return 0, false
	}
	return uint16(value - 1), true
}

// BackendThreadID is the backend thread id of the zero-based processor
// index; the inverse of ProcessorIndexFromBackendThreadID.
func BackendThreadID(index uint16) string {
	return fmt.Sprintf("p1.%x", uint32(index)+1)
}

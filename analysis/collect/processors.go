package collect

import (
	"encoding/binary"
	"fmt"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/backend/debuggerdata"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
)

// Reading a kernel dump's per-processor contexts without a PDB.
//
// ntoseye (src/session/lifecycle.rs read_processor_contexts and
// src/nt/cpu_state.rs) finds each processor's _KPRCB through the PDB symbol
// nt!KiProcessorBlock and, on ARM64, the offset of
// _KPRCB.ProcessorState.ContextFrame through the PDB's types. The debugger
// data block (KDDEBUGGER_DATA64) that every kernel dump points at carries
// both: KiProcessorBlock, OffsetPrcbContext (AMD64: where the _KPRCB keeps
// a pointer to the CONTEXT a dump reader takes) and
// OffsetPrcbProcStateContext (ARM64: where the _KPRCB embeds that
// CONTEXT). This file reads them from there.

// kdDebuggerDataSize is the in-memory size of KDDEBUGGER_DATA64 as far as
// this module decodes it.
var kdDebuggerDataSize = binary.Size(debuggerdata.KdDebuggerData64{})

// KernelDebuggerData is the located and decoded debugger data block.
type KernelDebuggerData struct {
	Address base.VirtAddr
	Source  debuggerdata.MetadataSource
	Data    debuggerdata.KdDebuggerData64
	// Complete is false when the block is shorter than the structure this
	// module decodes (an older Windows): fields past its size read zero.
	Complete bool
}

// LocateKernelDebuggerData finds the dump's KDDEBUGGER_DATA64 through the
// header's hint, checks its KDBG owner tag (and the kernel base, when the
// header gives one), and decodes it.
//
// A triage dump does not capture the kernel image's data, where the block
// lives, so there the hint reads nothing; the copy the triage data embeds
// (dmp.DmpInfo.TriageDebuggerData) is then decoded with the same checks,
// with Source debuggerdata.TriageDumpCopy. ntoseye stops at the hint and
// reads only a few fields of the copy.
func LocateKernelDebuggerData(memory base.MemoryReader, info *dmp.DmpInfo) (*KernelDebuggerData, error) {
	var expected *base.VirtAddr
	if info.KernBase != nil {
		kernBase := base.VirtAddr(*info.KernBase)
		expected = &kernBase
	}
	var reason string
	if info.DebuggerDataBlock == nil {
		reason = "the dump header names no debugger data block"
	} else {
		address := base.VirtAddr(*info.DebuggerDataBlock)
		kd, err := decodeDebuggerData(memory, address, debuggerdata.DumpHeader, expected)
		if err == nil {
			return kd, nil
		}
		reason = err.Error()
	}
	if len(info.TriageDebuggerData) == 0 {
		return nil, base.DebugInfo(reason)
	}
	// The copy is served at the address the block has in the kernel, when
	// the header names it.
	var address base.VirtAddr
	if info.DebuggerDataBlock != nil {
		address = base.VirtAddr(*info.DebuggerDataBlock)
	}
	kd, err := decodeDebuggerData(bytesAt{address, info.TriageDebuggerData}, address, debuggerdata.TriageDumpCopy, expected)
	if err != nil {
		return nil, base.DebugInfo(fmt.Sprintf("%s; the triage dump's copy: %v", reason, err))
	}
	return kd, nil
}

// decodeDebuggerData checks and decodes the debugger data block at address
// in memory.
func decodeDebuggerData(memory base.MemoryReader, address base.VirtAddr, source debuggerdata.MetadataSource, expected *base.VirtAddr) (*KernelDebuggerData, error) {
	candidate := debuggerdata.DebuggerDataCandidate{Address: address, Source: source}
	block := debuggerdata.LocateDebuggerDataBlock(memory, []debuggerdata.DebuggerDataCandidate{candidate}, expected)
	if block == nil {
		return nil, base.DebugInfo(fmt.Sprintf("no KDBG block at %#x (absent, encoded, or not captured)", uint64(address)))
	}
	size := min(int(block.RemoteSize), kdDebuggerDataSize)
	raw := make([]byte, kdDebuggerDataSize)
	if err := memory.ReadVirtual(block.Address, raw[:size]); err != nil {
		return nil, err
	}
	data, ok := debuggerdata.DecodeKdDebuggerData64(raw)
	if !ok {
		return nil, base.DebugInfo("KDDEBUGGER_DATA64 does not decode")
	}
	return &KernelDebuggerData{Address: block.Address, Source: block.Source, Data: data, Complete: size == kdDebuggerDataSize}, nil
}

// bytesAt serves data at address, and nothing else.
type bytesAt struct {
	address base.VirtAddr
	data    []byte
}

func (m bytesAt) ReadVirtual(address base.VirtAddr, buf []byte) error {
	if address < m.address || uint64(address-m.address)+uint64(len(buf)) > uint64(len(m.data)) {
		return base.AddressNotInDump(uint64(address))
	}
	copy(buf, m.data[address-m.address:])
	return nil
}

// ProcessorContexts are the raw CONTEXT records of a kernel dump's
// processors, nil for one that could not be read, with why.
type ProcessorContexts struct {
	Contexts [][]byte
	Warnings []string
}

// ReadProcessorContexts reads processors 0..count's CONTEXT from their
// _KPRCB, located through the debugger data: on AMD64 through the pointer
// at OffsetPrcbContext (offsetPrcbContext overrides it, as a triage dump's
// embedded KDBG copy gives it), on ARM64 at OffsetPrcbProcStateContext.
func ReadProcessorContexts(memory base.MemoryReader, a arch.Arch, kd *debuggerdata.KdDebuggerData64, count int, offsetPrcbContext *uint16) ProcessorContexts {
	out := ProcessorContexts{Contexts: make([][]byte, count)}
	if kd.KiProcessorBlock == 0 {
		out.Warnings = append(out.Warnings, "the debugger data gives no KiProcessorBlock")
		return out
	}
	var contextAt func(prcb base.VirtAddr) (base.VirtAddr, error)
	label := "PRCB"
	switch a {
	case arch.Amd64:
		offset := kd.OffsetPrcbContext
		if offsetPrcbContext != nil {
			offset = *offsetPrcbContext
		}
		if offset == 0 {
			out.Warnings = append(out.Warnings, "the debugger data gives no OffsetPrcbContext")
			return out
		}
		contextAt = func(prcb base.VirtAddr) (base.VirtAddr, error) {
			return readPointer(memory, prcb+base.VirtAddr(offset))
		}
	case arch.Arm64:
		label = "ARM64 PRCB"
		offset := kd.OffsetPrcbProcStateContext
		if offset == 0 {
			out.Warnings = append(out.Warnings, "the debugger data gives no OffsetPrcbProcStateContext")
			return out
		}
		contextAt = func(prcb base.VirtAddr) (base.VirtAddr, error) {
			return prcb + base.VirtAddr(offset), nil
		}
	default:
		out.Warnings = append(out.Warnings, fmt.Sprintf("unsupported architecture %v", a))
		return out
	}
	for i := range out.Contexts {
		prcb, err := readPointer(memory, base.VirtAddr(kd.KiProcessorBlock)+base.VirtAddr(i*8))
		if err == nil && prcb == 0 {
			err = base.DebugInfo(fmt.Sprintf("KiProcessorBlock[%d] contains a null processor pointer", i))
		}
		if err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("KiProcessorBlock[%d] unavailable: %v", i, err))
			continue
		}
		contextPtr, err := contextAt(prcb)
		if err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("failed to read %s[%d] context pointer: %v", label, i, err))
			continue
		}
		if contextPtr == 0 {
			out.Warnings = append(out.Warnings, fmt.Sprintf("PRCB[%d] Context pointer is null, skipping", i))
			continue
		}
		context := make([]byte, a.ContextSize())
		if err := memory.ReadVirtual(contextPtr, context); err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("failed to read %s[%d] context: %v", label, i, err))
			continue
		}
		out.Contexts[i] = context
	}
	return out
}

// CurrentThreads are each processor's current thread (_KPRCB.CurrentThread
// at OffsetPrcbCurrentThread), 0 where it does not read.
func CurrentThreads(memory base.MemoryReader, kd *debuggerdata.KdDebuggerData64, count int) []base.VirtAddr {
	threads := make([]base.VirtAddr, count)
	if kd.KiProcessorBlock == 0 || kd.OffsetPrcbCurrentThread == 0 {
		return threads
	}
	for i := range threads {
		prcb, err := readPointer(memory, base.VirtAddr(kd.KiProcessorBlock)+base.VirtAddr(i*8))
		if err != nil || prcb == 0 {
			continue
		}
		if thread, err := readPointer(memory, prcb+base.VirtAddr(kd.OffsetPrcbCurrentThread)); err == nil {
			threads[i] = thread
		}
	}
	return threads
}

func readPointer(memory base.MemoryReader, address base.VirtAddr) (base.VirtAddr, error) {
	var buf [8]byte
	if err := memory.ReadVirtual(address, buf[:]); err != nil {
		return 0, err
	}
	return base.VirtAddr(binary.LittleEndian.Uint64(buf[:])), nil
}

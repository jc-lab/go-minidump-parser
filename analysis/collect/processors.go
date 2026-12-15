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
func LocateKernelDebuggerData(memory base.MemoryReader, info *dmp.DmpInfo) (*KernelDebuggerData, error) {
	if info.DebuggerDataBlock == nil {
		return nil, base.DebugInfo("the dump header names no debugger data block")
	}
	candidate := debuggerdata.DebuggerDataCandidate{
		Address: base.VirtAddr(*info.DebuggerDataBlock),
		Source:  debuggerdata.DumpHeader,
	}
	var expected *base.VirtAddr
	if info.KernBase != nil {
		kernBase := base.VirtAddr(*info.KernBase)
		expected = &kernBase
	}
	block := debuggerdata.LocateDebuggerDataBlock(memory, []debuggerdata.DebuggerDataCandidate{candidate}, expected)
	if block == nil {
		return nil, base.DebugInfo(fmt.Sprintf("no KDBG block at %#x (absent, encoded, or not captured)", *info.DebuggerDataBlock))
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

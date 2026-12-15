package unwind

// Walking AMD64 frames: a pc's function in its image's .pdata (or a dynamic
// function table), the unwind format of arch/amd64's unwind.go run against
// the walked stack, and the prologs and leaves that have no unwind data to
// run. Ported from ntoseye's src/nt/unwind/amd64.rs.

import (
	"fmt"

	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	archunwind "github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

// resolveKind is the resolution of an rip against a module's unwind tables.
type resolveKind int

const (
	// resolveLeaf: a genuine leaf: the .pdata table is readable but has no
	// entry covering the rip (a function with no prolog to undo).
	resolveLeaf resolveKind = iota
	// resolveFound: an entry was found and its unwind data is resident.
	resolveFound
	// resolveHoled: the lookup was blocked by a paged-out hole in .pdata or
	// .xdata; an on-disk image could recover it.
	resolveHoled
)

type resolved struct {
	kind                   resolveKind
	unwindData, begin, end uint32
}

// resolveAmd64 is address in its module's unwind tables, with the module's
// base and the image the tables were read from. When the lookup or the
// unwind data lands in a paged-out hole, the complete on-disk image is
// asked for and used instead, so a module whose .pdata/.xdata isn't
// resident still unwinds. ok=false when no module holds address or its code
// is not loaded.
func (t *stackTracer) resolveAmd64(address uint64) (uint64, *pe.PeImage, resolved, bool) {
	module := t.moduleContaining(address)
	if module == nil {
		return 0, nil, resolved{}, false
	}
	moduleBase := uint64(module.info.BaseAddress)
	image, layout, ok := t.moduleCode(address)
	if !ok {
		return 0, nil, resolved{}, false
	}
	found := resolveFunction(image, layout, moduleBase, address)
	if found.kind == resolveHoled && !image.IsComplete() && t.upgradeModuleImage(address) {
		if image, layout, ok := t.moduleCode(address); ok {
			return moduleBase, image, resolveFunction(image, layout, moduleBase, address), true
		}
	}
	return moduleBase, image, found, true
}

// functionBodyAmd64 is the first instruction after the prolog of the
// function containing address.
func (t *stackTracer) functionBodyAmd64(address uint64) (uint64, bool) {
	moduleBase, image, found, ok := t.resolveAmd64(address)
	if !ok || found.kind != resolveFound {
		return 0, false
	}
	info, ok := amd64.ReadUnwindInfo(image, found.unwindData)
	if !ok {
		return 0, false
	}
	body := uint64(found.begin) + uint64(info.PrologSize())
	if body >= uint64(found.end) {
		return 0, false
	}
	return moduleBase + body, true
}

func (t *stackTracer) unwindOnceAmd64(context *archunwind.FrameRegisters) archunwind.Unwound {
	if t.moduleContaining(context.PC) == nil {
		if tableBase, function, ok := t.dynamicFunction(context.PC); ok {
			code := dynamicCode{memory: t.walker.Memory, base: tableBase}
			return amd64.UnwindByCodes(t, context, code, tableBase, function.UnwindData, function.Begin, function.End)
		}
		return t.unwindLeaf(context)
	}
	baseAddress, image, found, ok := t.resolveAmd64(context.PC)
	if !ok {
		return archunwind.Stopped
	}
	switch found.kind {
	case resolveLeaf:
		return t.unwindLeaf(context)
	case resolveHoled:
		// The Windows hypervisor maps no .pdata at all; without its file,
		// its prologs are all there is to unwind by.
		return t.unwindProlog(context, baseAddress)
	}
	if context.AfterCall && t.walker.Foreign != nil &&
		t.walker.Foreign.Module.ContainsAddress(base.VirtAddr(context.PC)) {
		return t.unwindForeignCaller(context, image, baseAddress, found)
	}
	return amd64.UnwindByCodes(t, context, image, baseAddress, found.unwindData, found.begin, found.end)
}

// unwindForeignCaller steps a caller frame of the foreign image (one
// stopped at a return address) by its file's unwind data, unless that data
// puts the caller's RSP off the 16-byte alignment that every call has and
// the function's prolog keeps it. From build 22621, the unwind data of some
// of the Windows hypervisor's assembly leaves out the prolog's sub rsp (its
// external-interrupt exit handler's, among them), so at a call there the
// data would take the return address from the spill area below the real
// one.
func (t *stackTracer) unwindForeignCaller(context *archunwind.FrameRegisters, image *pe.PeImage,
	baseAddress uint64, found resolved) archunwind.Unwound {
	byCodes := *context
	unwound := amd64.UnwindByCodes(t, &byCodes, image, baseAddress, found.unwindData, found.begin, found.end)
	if unwound.Kind == archunwind.Frame && !unwound.StackSwitch && context.SP%16 == 0 && byCodes.SP%16 != 0 {
		byProlog := *context
		if t.unwindProlog(&byProlog, baseAddress).Kind == archunwind.Prolog && byProlog.SP%16 == 0 {
			*context = byProlog
			return archunwind.PrologUnwound
		}
	}
	*context = byCodes
	return unwound
}

// unwindProlog unwinds a frame of code whose unwind data is not mapped by
// its function's prolog (see amd64.AnalyzeProlog), its function found among
// Walker.Foreign's FunctionStarts. A first frame in an epilog runs the
// epilog. The return address must follow a call in the image's code, and
// the prolog must decide the frame; otherwise the walk stops and the scan
// takes over.
func (t *stackTracer) unwindProlog(context *archunwind.FrameRegisters, baseAddress uint64) archunwind.Unwound {
	foreign := t.walker.Foreign
	if foreign == nil || len(foreign.FunctionStarts) == 0 {
		return archunwind.Stopped
	}
	image, _, ok := t.moduleCode(context.PC)
	if !ok {
		return archunwind.Stopped
	}
	rva := uint32(context.PC - baseAddress)
	start, end, ok := foreign.functionAt(rva)
	if !ok {
		return archunwind.Stopped
	}
	if !context.AfterCall {
		if code, ok := image.Read(int(rva), 16); ok {
			if unwound, isEpilog := amd64.UnwindIfEpilog(t, context, code, rva, start, end); isEpilog {
				if unwound.Kind == archunwind.Frame {
					return archunwind.PrologUnwound
				}
				return unwound
			}
		}
	}
	offset := int(rva - start)
	code, ok := image.Read(int(start), min(offset, amd64.PROLOG_BYTES))
	if !ok {
		return archunwind.Stopped
	}
	frame, ok := amd64.AnalyzeProlog(code, offset)
	if !ok {
		return archunwind.Stopped
	}
	rsp := context.SP + uint64(frame.Size)
	returnAddress, ok := t.StackU64(rsp)
	if !ok {
		return archunwind.Stopped
	}
	follows := false
	if returnAddress >= baseAddress {
		ret := returnAddress - baseAddress
		if ret >= longestCall && ret <= uint64(int(^uint(0)>>1)) {
			if before, ok := image.Read(int(ret-longestCall), longestCall); ok {
				follows = endsInCall(base.CodeMachineAmd64, before)
			}
		}
	}
	if !follows || !t.isExecutableAddress(returnAddress) {
		return archunwind.Stopped
	}
	for _, saved := range frame.Saved {
		// An unreadable slot leaves the caller's value unknown; keeping the
		// callee's would pass it off as the caller's.
		if value, ok := t.StackU64(context.SP + uint64(saved.Offset)); ok {
			context.Regs[saved.Register] = archunwind.Known(value)
		} else {
			context.Regs[saved.Register] = archunwind.Unknown
		}
	}
	context.PC = returnAddress
	context.SP = rsp + 8
	return archunwind.PrologUnwound
}

func (t *stackTracer) unwindLeaf(context *archunwind.FrameRegisters) archunwind.Unwound {
	returnAddress, ok := t.StackU64(context.SP)
	if !ok || !t.isReturnAddress(returnAddress) {
		return archunwind.Stopped
	}
	context.PC = returnAddress
	context.SP = saturatingAdd(context.SP, 8)
	return archunwind.FrameUnwound(false)
}

// frameBaseForAmd64 is the stack base frame-pointer-relative PDB locations
// are addressed from for the function containing context's rip. A missing
// or unreadable unwind record degrades to the recovered RSP rather than
// aborting the walk.
func (t *stackTracer) frameBaseForAmd64(context *archunwind.FrameRegisters) (uint64, bool) {
	fallback := func() (uint64, bool) { return context.SP, context.SP != 0 }
	if t.moduleContaining(context.PC) == nil {
		tableBase, function, ok := t.dynamicFunction(context.PC)
		if !ok {
			return 0, false
		}
		code := dynamicCode{memory: t.walker.Memory, base: tableBase}
		if info, ok := amd64.ReadUnwindInfo(code, function.UnwindData); ok {
			if value, ok := info.FrameRegisterValue(context); ok {
				return value, true
			}
		}
		return fallback()
	}
	_, image, found, ok := t.resolveAmd64(context.PC)
	if !ok || found.kind != resolveFound {
		return fallback()
	}
	if info, ok := amd64.ReadUnwindInfo(image, found.unwindData); ok {
		if value, ok := info.FrameRegisterValue(context); ok {
			return value, true
		}
	}
	return fallback()
}

// amd64Unwinder is the unwinder for AMD64 Windows code: UNWIND_INFO from
// .pdata, the prolog of code whose tables aren't mapped, and the machine
// frames of traps and interrupts.
type amd64Unwinder struct{}

func (amd64Unwinder) UnwindOnce(tracer *stackTracer, context *archunwind.FrameRegisters) archunwind.Unwound {
	unwound := tracer.unwindOnceAmd64(context)
	if unwound.Kind != archunwind.Stop {
		stackSwitch := unwound.Kind == archunwind.Frame && unwound.StackSwitch
		// Crossing a machine frame lands where an interrupt or trap stopped
		// the code, not after a call.
		context.AfterCall = !stackSwitch
		for _, index := range amd64.VolatileRegisters {
			context.Regs[index] = archunwind.Unknown
		}
	}
	return unwound
}

func (amd64Unwinder) FrameBase(tracer *stackTracer, context *archunwind.FrameRegisters) (uint64, bool) {
	return tracer.frameBaseForAmd64(context)
}

// CodeMachineAt is AMD64: a WOW64 process's x86 frames are walked apart,
// past its 64-bit ones.
func (amd64Unwinder) CodeMachineAt(*stackTracer, uint64) base.CodeMachine {
	return base.CodeMachineAmd64
}

// dynamicCode is the code and unwind data of a dynamic function table, read
// from the address space above the table's base. A read that reaches
// memory the dump does not hold fails, as a paged-out image block does.
type dynamicCode struct {
	memory base.MemoryReader
	base   uint64
}

func (d dynamicCode) Read(offset, length int) ([]byte, bool) {
	if offset < 0 || length < 0 {
		return nil, false
	}
	address := d.base + uint64(offset)
	if address < d.base {
		return nil, false
	}
	bytes := make([]byte, length)
	if d.memory.ReadVirtual(base.VirtAddr(address), bytes) != nil {
		return nil, false
	}
	return bytes, true
}

// runtimeFunctions is the RVA range [start, end) of image's runtime
// functions for code of machine (see pe.PeImage.RuntimeFunctionTable).
func runtimeFunctions(image *pe.PeImage, layout *pe.CodeLayout, machine base.CodeMachine) (int, int, bool) {
	return image.RuntimeFunctionTable(layout, machine)
}

// resolveFunction resolves rip against the image's unwind tables,
// distinguishing a true leaf from a paged-out hole so the caller knows
// whether an on-disk image would help.
func resolveFunction(image *pe.PeImage, layout *pe.CodeLayout, baseAddress, rip uint64) resolved {
	start, end, ok := runtimeFunctions(image, layout, base.CodeMachineAmd64)
	if !ok {
		return resolved{kind: resolveLeaf}
	}
	rva := uint32(rip - baseAddress)
	function, lookup := lookupRuntimeFunction((end-start)/amd64.RUNTIME_FUNCTION_SIZE, func(index int) (amd64.RUNTIME_FUNCTION, bool) {
		return amd64.RuntimeFunctionAt(image, start, index)
	}, rva)
	switch lookup {
	case lookupFound:
		if function.UnwindData&amd64.RUNTIME_FUNCTION_INDIRECT != 0 {
			// Followed once, as RtlLookupFunctionEntry does.
			primaryAt := int(function.UnwindData &^ amd64.RUNTIME_FUNCTION_INDIRECT)
			primary, ok := amd64.RuntimeFunctionAt(image, primaryAt, 0)
			switch {
			case ok && primary.UnwindData&amd64.RUNTIME_FUNCTION_INDIRECT == 0 && image.IsPresent(int(primary.UnwindData), 4):
				return resolved{resolveFound, primary.UnwindData, primary.BeginAddress, primary.EndAddress}
			case ok && primary.UnwindData&amd64.RUNTIME_FUNCTION_INDIRECT != 0:
				return resolved{kind: resolveLeaf}
			}
			return resolved{kind: resolveHoled}
		}
		// An entry is only usable if its unwind info (.xdata) is resident
		// too.
		if image.IsPresent(int(function.UnwindData), 4) {
			return resolved{resolveFound, function.UnwindData, function.BeginAddress, function.EndAddress}
		}
		// The entry exists but its unwind info is paged out: an on-disk
		// image would answer.
		return resolved{kind: resolveHoled}
	case lookupUnreadable:
		return resolved{kind: resolveHoled}
	}
	return resolved{kind: resolveLeaf}
}

type lookupResult int

const (
	lookupFound lookupResult = iota
	// lookupMissing: no entry covers the address: a leaf function.
	lookupMissing
	// lookupUnreadable: an entry the search needed could not be read.
	lookupUnreadable
)

// lookupRuntimeFunction finds the runtime function whose [BeginAddress,
// EndAddress) range covers rva, by binary search over the sorted .pdata
// table of count entries served by entry. The search touches log2(count)
// entries, so a demand-read image fetches only the blocks holding them.
func lookupRuntimeFunction(count int, entry func(int) (amd64.RUNTIME_FUNCTION, bool), rva uint32) (amd64.RUNTIME_FUNCTION, lookupResult) {
	low, high := 0, count
	for low < high {
		mid := low + (high-low)/2
		function, ok := entry(mid)
		if !ok {
			return amd64.RUNTIME_FUNCTION{}, lookupUnreadable
		}
		switch {
		case rva < function.BeginAddress:
			high = mid
		case rva >= function.EndAddress:
			low = mid + 1
		default:
			return function, lookupFound
		}
	}
	return amd64.RUNTIME_FUNCTION{}, lookupMissing
}

// Unwind is an entry's decoded unwind data, by form: *amd64.Amd64UnwindInfo
// (form "amd64"), *arm64.Arm64PackedUnwind (form "packed") or
// *arm64.Arm64XdataUnwind (form "xdata"). (ntoseye's arch::unwind::Unwind
// enum, which arch/unwind cannot hold in Go.)
type Unwind interface {
	Form() string
}

// FunctionEntry is the function-table entry that covers an address, and
// the entry of each chained parent (.fnent).
type FunctionEntry struct {
	// Module is the module that contains the function.
	Module    string `json:"module"`
	ImageBase uint64 `json:"image_base"`
	// Entries are the entry that covers the address, then each parent that
	// its chained unwind info names, in order.
	Entries []RuntimeFunction `json:"entries"`
	// Incomplete is the reason that the chain ends before its last parent;
	// nil if the chain is complete.
	Incomplete *string `json:"incomplete"`
}

// RuntimeFunction is one function-table entry and its unwind data.
// Addresses are absolute, and the *Rva fields hold the raw image-relative
// values.
type RuntimeFunction struct {
	Begin    uint64 `json:"begin"`
	End      uint64 `json:"end"`
	BeginRva uint32 `json:"begin_rva"`
	EndRva   uint32 `json:"end_rva"`
	// UnwindInfo is the address of the unwind info; nil for ARM64 packed
	// unwind data.
	UnwindInfo *uint64 `json:"unwind_info"`
	// UnwindData is the raw unwind word of the entry: the RVA of the unwind
	// info, or the packed unwind data on ARM64 when its low two bits (the
	// flag) are not zero.
	UnwindData uint32 `json:"unwind_data"`
	// Symbol is the label at Begin (see Walker.Label).
	Symbol string `json:"symbol"`
	// Unwind is the decoded unwind data; nil if it cannot be read.
	Unwind Unwind `json:"unwind"`
}

func newRuntimeFunction(imageBase uint64, begin, end, unwindData uint32, symbol func(uint64) string, decoded Unwind) RuntimeFunction {
	va := func(rva uint32) uint64 { return imageBase + uint64(rva) }
	var unwindInfo *uint64
	if _, packed := decoded.(*arm64.Arm64PackedUnwind); !packed {
		address := va(unwindData)
		unwindInfo = &address
	}
	return RuntimeFunction{
		Begin:      va(begin),
		End:        va(end),
		BeginRva:   begin,
		EndRva:     end,
		UnwindInfo: unwindInfo,
		UnwindData: unwindData,
		Symbol:     symbol(va(begin)),
		Unwind:     decoded,
	}
}

// PrimaryLookupKind is what PrimaryFunctionBegin found.
type PrimaryLookupKind int

const (
	// PrimaryFound: the address of the function's first instruction.
	PrimaryFound PrimaryLookupKind = iota
	// PrimaryMissing: no entry covers the address, or its chain is
	// unreadable or too deep.
	PrimaryMissing
	// PrimaryHoled: the lookup hit a paged-out hole an on-disk image could
	// fill.
	PrimaryHoled
)

// PrimaryFunctionBegin is where the function whose code covers address
// starts: its function-table entry's begin, or, for a fragment the compiler
// split off from its function (a cold block, whose unwind info chains to
// its function's entry), the begin of the last entry of the chain. What a
// symbolizer names such a fragment after.
func PrimaryFunctionBegin(image *pe.PeImage, layout *pe.CodeLayout, baseAddress, address uint64) (uint64, PrimaryLookupKind) {
	found := resolveFunction(image, layout, baseAddress, address)
	switch found.kind {
	case resolveLeaf:
		return 0, PrimaryMissing
	case resolveHoled:
		return 0, PrimaryHoled
	}
	begin, unwindData := found.begin, found.unwindData
	for range amd64.MaxChainDepth + 1 {
		parsed, ok := amd64.ReadUnwindInfo(image, unwindData)
		if !ok {
			return 0, PrimaryHoled
		}
		parent := parsed.Parent()
		if parent == nil {
			return baseAddress + uint64(begin), PrimaryFound
		}
		begin, unwindData = parent.BeginAddress, parent.UnwindData
	}
	return 0, PrimaryMissing
}

// entryLookupKind is what describeFunctionEntry found.
type entryLookupKind int

const (
	entryFound entryLookupKind = iota
	// entryLeaf: no entry covers the address: a leaf function, or not code.
	entryLeaf
	// entryHoled: the lookup hit a paged-out hole an on-disk image could
	// fill.
	entryHoled
)

type entryLookup struct {
	kind       entryLookupKind
	entries    []RuntimeFunction
	incomplete *string
}

// describeFunctionEntry is the function-table entry covering address and
// its unwind data, chained parents included.
func describeFunctionEntry(image *pe.PeImage, layout *pe.CodeLayout, baseAddress, address uint64,
	symbol func(uint64) string) entryLookup {
	found := resolveFunction(image, layout, baseAddress, address)
	switch found.kind {
	case resolveLeaf:
		return entryLookup{kind: entryLeaf}
	case resolveHoled:
		return entryLookup{kind: entryHoled}
	}
	return describeEntryChain(image, baseAddress,
		amd64.RUNTIME_FUNCTION{BeginAddress: found.begin, EndAddress: found.end, UnwindData: found.unwindData}, symbol)
}

// describeEntryChain is function and its chained parents, their unwind data
// read from code: the image or the memory above a dynamic function table's
// baseAddress.
func describeEntryChain(code archunwind.UnwindBytes, baseAddress uint64, function amd64.RUNTIME_FUNCTION,
	symbol func(uint64) string) entryLookup {
	var entries []RuntimeFunction
	var incomplete *string
	next := &function
	for next != nil {
		function := *next
		next = nil
		if len(entries) > amd64.MaxChainDepth {
			reason := fmt.Sprintf("chain not followed past %d parents", amd64.MaxChainDepth)
			incomplete = &reason
			break
		}
		info, parent, ok := amd64.DescribeUnwindInfo(code, function.UnwindData, baseAddress, symbol)
		var decoded Unwind
		if ok {
			decoded = info
			next = parent
		} else {
			reason := fmt.Sprintf("unwind info at RVA %#x is unreadable", function.UnwindData)
			incomplete = &reason
		}
		entries = append(entries, newRuntimeFunction(baseAddress, function.BeginAddress, function.EndAddress,
			function.UnwindData, symbol, decoded))
	}
	return entryLookup{kind: entryFound, entries: entries, incomplete: incomplete}
}

// FunctionRange is the runtime-function entry containing address, as
// absolute [begin, end). PE exception metadata is the authoritative function
// boundary: it remains correct when symbols are sparse and avoids
// disassembling into the next function. A paged-out .pdata or .xdata range
// is retried against the on-disk image (Walker.OnDisk). Code no module
// holds, such as JIT-compiled code, is looked up in the dynamic function
// tables, as the unwinder does. ok=false when no entry covers it (x86 code
// has none).
func (w *Walker) FunctionRange(address uint64) (uint64, uint64, bool) {
	rangeOf := func(image *pe.PeImage, layout *pe.CodeLayout, moduleBase uint64, machine base.CodeMachine) (uint64, uint64, bool) {
		// x86 code has no runtime functions.
		if machine == base.CodeMachineX86 || address < moduleBase || address-moduleBase > 0xffff_ffff {
			return 0, 0, false
		}
		rva := uint32(address - moduleBase)
		start, end, ok := runtimeFunctions(image, layout, machine)
		if !ok {
			return 0, 0, false
		}
		if machine == base.CodeMachineArm64 {
			function, lookup := lookupArm64RuntimeFunction(image, start, end, rva)
			if lookup != lookupFound {
				return 0, 0, false
			}
			return moduleBase + uint64(function.Begin), moduleBase + uint64(function.End), true
		}
		function, lookup := lookupRuntimeFunction((end-start)/amd64.RUNTIME_FUNCTION_SIZE, func(index int) (amd64.RUNTIME_FUNCTION, bool) {
			return amd64.RuntimeFunctionAt(image, start, index)
		}, rva)
		if lookup != lookupFound {
			return 0, 0, false
		}
		return moduleBase + uint64(function.BeginAddress), moduleBase + uint64(function.EndAddress), true
	}

	tracer := newStackTracer(w)
	module := tracer.moduleContaining(address)
	if module == nil {
		tableBase, function, ok := tracer.dynamicFunction(address)
		if !ok {
			return 0, 0, false
		}
		return tableBase + uint64(function.Begin), tableBase + uint64(function.End), true
	}
	moduleBase := uint64(module.info.BaseAddress)
	machine := tracer.codeMachineAt(address)
	image, layout, ok := tracer.moduleCode(address)
	if !ok {
		return 0, 0, false
	}
	if begin, end, ok := rangeOf(image, layout, moduleBase, machine); ok {
		return begin, end, true
	}
	if !image.IsComplete() && tracer.upgradeModuleImage(address) {
		if image, layout, ok := tracer.moduleCode(address); ok {
			return rangeOf(image, layout, moduleBase, machine)
		}
	}
	return 0, 0, false
}

// FunctionEntry is the function-table entry covering address and its
// unwind data (.fnent): AMD64's with its chained parents, or ARM64's packed
// or .xdata form. Paged-out .pdata or .xdata is read from the on-disk image,
// as the unwinder does, and code no module holds from the dynamic function
// tables. Entries are labeled by Walker.Label.
func (w *Walker) FunctionEntry(address uint64) (*FunctionEntry, error) {
	tracer := newStackTracer(w)
	symbol := w.Label
	module := tracer.moduleContaining(address)
	if module == nil {
		tableBase, function, ok := tracer.dynamicFunction(address)
		if !ok {
			return nil, base.DebugInfo(fmt.Sprintf(
				"%#x is neither in a loaded module nor in a dynamic function table", address))
		}
		// A dynamic table's unwind data lies in process memory above its
		// base.
		code := dynamicCode{memory: w.Memory, base: tableBase}
		var found entryLookup
		if tracer.codeMachineAt(address) == base.CodeMachineArm64 {
			found = describeArm64Entry(code, tableBase, Arm64Function{
				Begin: function.Begin, End: function.End, UnwindData: function.UnwindData,
			}, symbol)
		} else {
			found = describeEntryChain(code, tableBase, amd64.RUNTIME_FUNCTION{
				BeginAddress: function.Begin, EndAddress: function.End, UnwindData: function.UnwindData,
			}, symbol)
		}
		if found.kind != entryFound {
			return nil, base.DebugInfo(fmt.Sprintf(
				"the unwind data of the dynamic function at %#x is unreadable", address))
		}
		return &FunctionEntry{
			Module:     "a dynamic function table",
			ImageBase:  tableBase,
			Entries:    found.entries,
			Incomplete: found.incomplete,
		}, nil
	}
	moduleBase, name := uint64(module.info.BaseAddress), module.info.ShortName
	machine := tracer.codeMachineAt(address)
	if machine == base.CodeMachineX86 {
		return nil, base.DebugInfo(fmt.Sprintf("%#x is x86 code, which has no function table", address))
	}
	lookup := func() (entryLookup, bool, bool) {
		image, layout, ok := tracer.moduleCode(address)
		if !ok {
			return entryLookup{}, false, false
		}
		if machine == base.CodeMachineArm64 {
			return describeArm64FunctionEntry(image, layout, moduleBase, address, symbol), image.IsComplete(), true
		}
		return describeFunctionEntry(image, layout, moduleBase, address, symbol), image.IsComplete(), true
	}
	unreadable := base.DebugInfo(fmt.Sprintf("the image of %s is unreadable", name))
	found, complete, ok := lookup()
	if !ok {
		return nil, unreadable
	}
	if found.kind == entryHoled && !complete && tracer.upgradeModuleImage(address) {
		if found, _, ok = lookup(); !ok {
			return nil, unreadable
		}
	}
	switch found.kind {
	case entryLeaf:
		return nil, base.DebugInfo(fmt.Sprintf(
			"no function table entry in %s covers %#x; a leaf function has none", name, address))
	case entryHoled:
		return nil, base.DebugInfo(fmt.Sprintf(
			"the function table of %s is paged out at %#x, and no on-disk image was found", name, address))
	}
	return &FunctionEntry{
		Module:     name,
		ImageBase:  moduleBase,
		Entries:    found.entries,
		Incomplete: found.incomplete,
	}, nil
}

// FunctionBody is the first instruction after the prolog of the function
// containing address (where a breakpoint on a function's body goes).
func (w *Walker) FunctionBody(address uint64) (uint64, bool) {
	return newStackTracer(w).functionBodyAmd64(address)
}

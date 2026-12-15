package unwind

// Walking ARM64 frames: a pc's function in its image's .pdata (or a dynamic
// function table), the unwind format of arch/arm64's unwind.go run against
// the walked stack, and the frame pointer and frame base a frame's locals
// are found by. Ported from ntoseye's src/nt/unwind/arm64.rs, less
// context_switch_frame (which needs KTHREAD by PDB layout) and the
// frame_pointer_at_body_arm64 only it uses.

import (
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	archunwind "github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

// Arm64Function is an ARM64 .pdata entry and the function range it covers.
type Arm64Function struct {
	Begin      uint32
	End        uint32
	UnwindData uint32
}

// lookupArm64RuntimeFunction finds the ARM64 runtime-function entry
// containing rva in the exception directory [pdataStart, pdataEnd). ARM64
// .pdata records are sorted 8-byte {BeginAddress, UnwindData} pairs; unlike
// AMD64, the end address must be decoded from packed unwind data or the
// .xdata header. lookupMissing: no entry covers the address (a leaf
// function); lookupUnreadable: an entry or .xdata header the search needed
// could not be read.
func lookupArm64RuntimeFunction(image archunwind.UnwindBytes, pdataStart, pdataEnd int, rva uint32) (Arm64Function, lookupResult) {
	low, high := 0, (pdataEnd-pdataStart)/arm64.RUNTIME_FUNCTION_SIZE
	for low < high {
		mid := low + (high-low)/2
		begin, _, ok := arm64.RuntimeFunctionAt(image, pdataStart, mid)
		if !ok {
			return Arm64Function{}, lookupUnreadable
		}
		if begin <= rva {
			low = mid + 1
		} else {
			high = mid
		}
	}
	if low == 0 {
		return Arm64Function{}, lookupMissing
	}
	begin, unwindData, ok := arm64.RuntimeFunctionAt(image, pdataStart, low-1)
	if !ok {
		return Arm64Function{}, lookupUnreadable
	}
	length, ok := arm64.FunctionLength(image, unwindData)
	if !ok {
		return Arm64Function{}, lookupUnreadable
	}
	end := begin + length
	if length != 0 && end >= begin && rva < end {
		return Arm64Function{Begin: begin, End: end, UnwindData: unwindData}, lookupFound
	}
	return Arm64Function{}, lookupMissing
}

// describeArm64FunctionEntry is the .pdata entry covering address and its
// unwind data. symbol names an image address.
func describeArm64FunctionEntry(image *pe.PeImage, layout *pe.CodeLayout, imageBase, address uint64,
	symbol func(uint64) string) entryLookup {
	start, end, ok := runtimeFunctions(image, layout, base.CodeMachineArm64)
	if !ok {
		return entryLookup{kind: entryLeaf}
	}
	if address-imageBase > 0xffff_ffff {
		return entryLookup{kind: entryLeaf}
	}
	function, lookup := lookupArm64RuntimeFunction(image, start, end, uint32(address-imageBase))
	switch lookup {
	case lookupMissing:
		return entryLookup{kind: entryLeaf}
	case lookupUnreadable:
		return entryLookup{kind: entryHoled}
	}
	return describeArm64Entry(image, imageBase, function, symbol)
}

// describeArm64Entry is function and its unwind data, read from code: the
// image or the memory above a dynamic function table's imageBase.
func describeArm64Entry(code archunwind.UnwindBytes, imageBase uint64, function Arm64Function,
	symbol func(uint64) string) entryLookup {
	described, ok := arm64.DescribeArm64Unwind(code, function.UnwindData, imageBase, symbol)
	if !ok {
		return entryLookup{kind: entryHoled}
	}
	return entryLookup{
		kind: entryFound,
		entries: []RuntimeFunction{newRuntimeFunction(imageBase, function.Begin, function.End,
			function.UnwindData, symbol, described)},
	}
}

// arm64Resolved is the resolution of a pc against a module's ARM64 unwind
// tables: resolveLeaf when no module or no .pdata entry covers the pc,
// resolveHoled when the lookup or the unwind data lies in a paged-out hole.
type arm64Resolved struct {
	kind     resolveKind
	base     uint64
	function Arm64Function
	unwind   *arm64.UnwindData
}

func resolveArm64In(image *pe.PeImage, layout *pe.CodeLayout, imageBase, pc uint64) arm64Resolved {
	start, end, ok := runtimeFunctions(image, layout, base.CodeMachineArm64)
	if !ok {
		return arm64Resolved{kind: resolveLeaf}
	}
	if pc-imageBase > 0xffff_ffff {
		return arm64Resolved{kind: resolveLeaf}
	}
	function, lookup := lookupArm64RuntimeFunction(image, start, end, uint32(pc-imageBase))
	switch lookup {
	case lookupMissing:
		return arm64Resolved{kind: resolveLeaf}
	case lookupUnreadable:
		return arm64Resolved{kind: resolveHoled}
	}
	unwind, ok := arm64.ReadUnwindData(image, function.UnwindData)
	if !ok {
		return arm64Resolved{kind: resolveHoled}
	}
	return arm64Resolved{kind: resolveFound, base: imageBase, function: function, unwind: unwind}
}

// arm64Unwinder is the unwinder for ARM64 Windows code: packed and .xdata
// unwind codes from .pdata, the kernel's trap, machine and context frames,
// and, for x64 code an ARM64EC process runs under emulation, the AMD64
// unwinder on the x64 registers the emulator keeps.
type arm64Unwinder struct{}

func (arm64Unwinder) UnwindOnce(tracer *stackTracer, context *archunwind.FrameRegisters) archunwind.Unwound {
	if tracer.codeMachineAt(arm64LookupPC(context)) == base.CodeMachineAmd64 {
		return tracer.unwindOnceEmulatedAmd64(context)
	}
	return tracer.unwindOnceArm64(context)
}

func (arm64Unwinder) FrameBase(tracer *stackTracer, context *archunwind.FrameRegisters) (uint64, bool) {
	return tracer.frameBaseForArm64(context)
}

// CodeMachineAt: an emulated x64 image, or the x64 ranges of a hybrid one,
// are AMD64; code outside any image (the emulator's translation cache) is
// the processor's own.
func (arm64Unwinder) CodeMachineAt(tracer *stackTracer, address uint64) base.CodeMachine {
	module := tracer.moduleContaining(address)
	if module == nil || module.layout == nil {
		return base.CodeMachineArm64
	}
	return module.layout.MachineAt(uint32(address - uint64(module.info.BaseAddress)))
}

// resolveArm64 resolves pc's function, upgrading a holed in-memory image
// to the on-disk one when that could answer.
func (t *stackTracer) resolveArm64(pc uint64) arm64Resolved {
	module := t.moduleContaining(pc)
	if module == nil {
		return t.resolveDynamicArm64(pc)
	}
	imageBase := uint64(module.info.BaseAddress)
	image, layout, ok := t.moduleCode(pc)
	if !ok {
		return arm64Resolved{kind: resolveHoled}
	}
	found := resolveArm64In(image, layout, imageBase, pc)
	if found.kind == resolveHoled && !image.IsComplete() && t.upgradeModuleImage(pc) {
		if image, layout, ok := t.moduleCode(pc); ok {
			return resolveArm64In(image, layout, imageBase, pc)
		}
	}
	return found
}

// resolveDynamicArm64 is pc in code no module holds, such as JIT-compiled
// code, by the dynamic function tables, whose unwind data is in process
// memory above each table's base.
func (t *stackTracer) resolveDynamicArm64(pc uint64) arm64Resolved {
	tableBase, function, ok := t.dynamicFunction(pc)
	if !ok {
		return arm64Resolved{kind: resolveLeaf}
	}
	code := dynamicCode{memory: t.walker.Memory, base: tableBase}
	unwind, ok := arm64.ReadUnwindData(code, function.UnwindData)
	if !ok {
		return arm64Resolved{kind: resolveHoled}
	}
	return arm64Resolved{
		kind:     resolveFound,
		base:     tableBase,
		function: Arm64Function{Begin: function.Begin, End: function.End, UnwindData: function.UnwindData},
		unwind:   unwind,
	}
}

// arm64LookupPC is where a frame's function and unwind state are looked
// up: a frame returned into is suspended in the call 4 bytes before its pc,
// and a call that ends a function returns into the next one.
func arm64LookupPC(context *archunwind.FrameRegisters) uint64 {
	if context.AfterCall {
		return context.PC - 4
	}
	return context.PC
}

// clearArm64Volatile forgets the registers a call clobbers (x0-x17).
func clearArm64Volatile(context *archunwind.FrameRegisters) {
	for index := range arm64.VolatileRegisterCount {
		context.Regs[index] = archunwind.Unknown
	}
}

func (t *stackTracer) unwindOnceArm64(context *archunwind.FrameRegisters) archunwind.Unwound {
	pc := arm64LookupPC(context)
	sp := context.SP
	var resume arm64.Resume
	found := t.resolveArm64(pc)
	switch {
	case found.kind == resolveFound:
		offset := uint32(pc-found.base) - found.function.Begin
		var ok bool
		resume, ok = found.unwind.Step(offset, context, t)
		if !ok {
			// An unreadable stack or an unsupported code.
			return archunwind.Stopped
		}
	// A function with no unwind data never moves sp or saves lr, so it
	// returns straight through lr. Only the frame a thread stopped in can be
	// one: a caller made a call, which saved lr.
	case found.kind == resolveLeaf && !context.AfterCall:
		resume = arm64.Resume{Kind: arm64.ResumeReturn}
	case context.AfterCall:
		return t.unwindFrameRecordArm64(context)
	default:
		// No resident unwind data.
		return archunwind.Stopped
	}

	if resume.Kind == arm64.ResumeInterrupted {
		context.PC = arm64.StripPac(context.PC)
		context.AfterCall = false
		if !resume.Full {
			clearArm64Volatile(context)
		}
		return archunwind.FrameUnwound(true)
	}
	lr := context.Regs[arm64.LR]
	if !lr.Known {
		return archunwind.Stopped
	}
	// A thread's initial frame saves a zero lr: the stack ends.
	if lr.Value == 0 {
		context.PC = 0
		return archunwind.FrameUnwound(false)
	}
	returnAddress := arm64.StripPac(lr.Value)
	// A return to the frame's own address is a recursive call when the
	// unwind moved up the stack, and a walk going nowhere when it did not.
	if returnAddress == context.PC && context.SP <= sp {
		return archunwind.Stopped
	}
	if !t.isReturnAddress(returnAddress) {
		return archunwind.Stopped
	}
	context.PC = returnAddress
	context.AfterCall = true
	clearArm64Volatile(context)
	return archunwind.FrameUnwound(false)
}

// unwindFrameRecordArm64 unwinds a caller whose unwind data is not there to
// read, by the frame record (the caller's x29 and lr) its x29 points at:
// the Windows ARM64 ABI has every function that makes a frame keep x29 at
// its record, for walks without unwind data. .NET's JIT code has none an
// unwinder can read (an in-process callback gives it), and an NGEN image's
// may be paged out with no file to fetch. The caller's sp is not known past
// the record's end, where its frame starts at least; a caller with unwind
// data that addresses its frame from sp unwinds from there.
func (t *stackTracer) unwindFrameRecordArm64(context *archunwind.FrameRegisters) archunwind.Unwound {
	// The record is in the frame: at or above its sp.
	fpRegister := context.Regs[arm64.FP]
	if !fpRegister.Known || fpRegister.Value < context.SP || fpRegister.Value%8 != 0 {
		return archunwind.Stopped
	}
	fp := fpRegister.Value
	callerFP, ok1 := t.StackU64(fp)
	lr, ok2 := t.StackU64(fp + 8)
	if !ok1 || !ok2 {
		return archunwind.Stopped
	}
	returnAddress := arm64.StripPac(lr)
	// The caller's record is further up the stack, or there is none.
	if callerFP != 0 && callerFP <= fp || !t.isReturnAddress(returnAddress) || !t.followsCall(returnAddress) {
		return archunwind.Stopped
	}
	context.PC = returnAddress
	context.SP = fp + 16
	context.AfterCall = true
	clearArm64Volatile(context)
	context.Regs[arm64.FP] = archunwind.Known(callerFP)
	// The caller's own lr is in the next record down, not known here.
	context.Regs[arm64.LR] = archunwind.Unknown
	return archunwind.FrameUnwound(false)
}

// frameBaseForArm64 is the base PDB frame-relative locals are addressed
// from: x29 in a function whose prolog establishes it, else sp.
func (t *stackTracer) frameBaseForArm64(context *archunwind.FrameRegisters) (uint64, bool) {
	found := t.resolveArm64(arm64LookupPC(context))
	if found.kind == resolveFound && found.unwind.SetsFramePointer() {
		if fp := context.Regs[arm64.FP]; fp.Known {
			return fp.Value, true
		}
	}
	return context.SP, context.SP != 0
}

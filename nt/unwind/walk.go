package unwind

// Assembling a recovered trace from a seed register context: the unwind
// loop and per-frame register recovery. Ported from ntoseye's
// src/nt/unwind/walk.rs (less its lazy symbol loading and inline frames).

import (
	"maps"

	archunwind "github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
)

type rawFrame struct {
	context   archunwind.FrameRegisters
	source    FrameSource
	frameBase *uint64
}

// StackTraceSeeded walks from context, the first frame's registers, which
// is listed with initialSource (SourceCurrent for a thread's live or
// captured registers, SourceSeed for a context saved elsewhere).
// initialRegisters are the registers reported for the first frame besides
// those context knows. At most limit frames are listed (at least one); the
// rest are counted in Truncated.
func (w *Walker) StackTraceSeeded(context archunwind.FrameRegisters, initialSource FrameSource, limit int,
	initialRegisters map[string]uint64) RecoveredStackTrace {
	limit = max(limit, 1)
	tracer := newStackTracer(w)
	seen := map[uint64]bool{context.PC: true}
	raw := []rawFrame{{context, initialSource, optional(tracer.frameBaseFor(&context))}}

	// RSP normally advances every step. A trap/interrupt frame or a
	// function that switches stacks can move it to a different stack, so
	// the hard frame cap remains the final corruption guard.
	reachedEnd := false
	for range MaxUnwindFrames {
		if len(raw) >= limit {
			break
		}
		// A foreign image's stack starts at one of its entry points:
		// nothing above its frame belongs to the stack, and its unwind data
		// names no caller.
		if tracer.atForeignStackBase(&context) {
			reachedEnd = true
			break
		}
		previousRip, previousRsp := context.PC, context.SP

		unwound := tracer.unwindOnce(&context)
		var stackSwitch bool
		var source FrameSource
		switch unwound.Kind {
		case archunwind.Stop:
		case archunwind.Frame:
			stackSwitch, source = unwound.StackSwitch, SourceUnwind
		case archunwind.Prolog:
			stackSwitch, source = false, SourceProlog
		}
		if unwound.Kind == archunwind.Stop {
			break
		}

		// A zero return address is the thread's initial frame: nothing
		// above it belongs to the thread, so there is nothing to scan
		// either.
		if context.PC == 0 {
			reachedEnd = true
			break
		}
		// The foreign image's root maps no NT code, and its own stacks hold
		// only its own return addresses: an unwind that leaves its image
		// has gone past the stack's base.
		if w.Foreign != nil && !w.Foreign.Module.ContainsAddress(base.VirtAddr(context.PC)) {
			reachedEnd = true
			break
		}
		// A frame that returns to its own address is a recursive call when
		// the stack moved, and a walk going nowhere when it did not.
		if context.PC == previousRip && context.SP == previousRsp {
			break
		}
		// Nothing runs in the never-mapped first 64 KiB or at a
		// non-canonical address, so a value there is no return address:
		// the unwind went wrong (a context short of registers, a stale
		// slot), and the stack is scanned from here instead of listing it
		// as a frame.
		if !couldBeReturnAddress(context.PC, w.Arch) {
			break
		}
		// A return that pops its address always climbs the stack; a leaf
		// returning through a link register leaves sp where it was. Only a
		// move to another of the processor's stacks goes down.
		stackRegressed := context.SP < previousRsp
		if returnPopsAddress(w.Arch) {
			stackRegressed = context.SP <= previousRsp
		}
		if !stackSwitch && stackRegressed && !tracer.switchedStacks(previousRsp, context.SP) {
			break
		}
		seen[context.PC] = true
		raw = append(raw, rawFrame{context, source, optional(tracer.frameBaseFor(&context))})
	}

	remaining := 0
	if !reachedEnd {
		remaining = max(limit-len(raw), 0)
	}
	for _, found := range tracer.scanStack(context.SP, seen, remaining) {
		scanContext := archunwind.NewFrameRegisters(w.Arch.CodeMachine(), found.ip, found.sp)
		// A scan only accepts slots holding return addresses.
		scanContext.AfterCall = true
		raw = append(raw, rawFrame{scanContext, SourceScan, optional(tracer.frameBaseFor(&scanContext))})
	}

	var stacktrace RecoveredStackTrace
	for index, frame := range raw {
		var registers map[string]uint64
		if index == 0 {
			registers = maps.Clone(initialRegisters)
			if registers == nil {
				registers = make(map[string]uint64)
			}
		} else {
			registers = make(map[string]uint64)
		}
		maps.Copy(registers, NamedValues(w.Arch, &frame.context))
		recordRecoveredFrame(&stacktrace, limit, RecoveredFrame{
			Frame:     w.describeFrame(&frame.context, frame.source),
			Registers: registers,
			FrameBase: frame.frameBase,
		})
	}
	return stacktrace
}

func recordRecoveredFrame(stacktrace *RecoveredStackTrace, limit int, frame RecoveredFrame) {
	if len(stacktrace.Frames) < limit {
		stacktrace.Frames = append(stacktrace.Frames, frame)
	} else {
		stacktrace.Truncated++
	}
}

func optional(value uint64, ok bool) *uint64 {
	if !ok {
		return nil
	}
	return &value
}

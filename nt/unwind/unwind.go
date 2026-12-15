// Package unwind walks a thread's stack without symbols: from a register
// context, by each function's unwind data (.pdata/.xdata, or a user dump's
// dynamic function tables), by a function's prolog where the unwind data is
// not mapped, and by scanning the stack for return addresses when neither
// answers.
//
// Ported from ntoseye's src/nt/unwind.rs and src/nt/unwind/{amd64,arm64,
// arm64ec,tracer,walk}.rs. ntoseye's walk reads through its Target, Session and
// SymbolStore; here a Walker is given what a dump reader has: a
// base.MemoryReader, the module list, an ImageProvider for module images,
// and optional hooks (an on-disk image, dynamic function tables). Frames
// carry no symbols: each names its module and RVA and a best-effort label
// from the module's exports, for a later step with PDBs to symbolize.
package unwind

import (
	"fmt"
	"strings"
	"sync"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	archunwind "github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// MaxUnwindFrames is a hard cap on frames walked, so a stack switch (which
// relaxes the sp-advances guard) can't let a cyclic or corrupt stack spin
// forever.
const MaxUnwindFrames = 1024

// FrameSource is how the walk recovered a frame. Its JSON form is its tag:
// current, seed, unwind, prolog, or scan.
type FrameSource int

const (
	// SourceCurrent is the frame the given registers describe.
	SourceCurrent FrameSource = iota
	// SourceSeed is a first frame from a saved context rather than live
	// registers.
	SourceSeed
	// SourceUnwind is a caller found by unwind data.
	SourceUnwind
	// SourceProlog is a caller found by analyzing its function's prolog,
	// for code whose unwind data is not mapped.
	SourceProlog
	// SourceScan is a return address found by scanning the stack.
	SourceScan
)

func (s FrameSource) String() string {
	switch s {
	case SourceCurrent:
		return "current"
	case SourceSeed:
		return "seed"
	case SourceUnwind:
		return "unwind"
	case SourceProlog:
		return "prolog"
	case SourceScan:
		return "scan"
	}
	return "unknown"
}

// MarshalText renders the source as its tag.
func (s FrameSource) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// StackFrame is one frame of a stack walk. In place of ntoseye's symbol, it
// names the module the instruction pointer is in and the RVA there, and a
// best-effort label without a PDB.
type StackFrame struct {
	// IP is the instruction pointer.
	IP uint64 `json:"ip"`
	// SP is the stack pointer.
	SP uint64 `json:"sp"`
	// Source is how the walk recovered the frame.
	Source FrameSource `json:"source"`
	// MachineFrame is the hardware-pushed machine frame the walk crossed to
	// reach this frame: the trap or interrupt that stopped it here. On
	// Windows it is the tail of the handler's _KTRAP_FRAME.
	MachineFrame *uint64 `json:"machine_frame"`
	// ModuleIndex is the index in Walker.Modules of the module holding IP;
	// nil when none does (or it is Walker.Foreign's image).
	ModuleIndex *int `json:"module_index"`
	// Module is the image name of the module holding IP, nil when none
	// does.
	Module *string `json:"module"`
	// RVA is IP's offset in that module.
	RVA *uint32 `json:"rva"`
	// Label is module!Export+0xoff when an export of the module precedes
	// IP in its code, else module+0xoff, else IP in hex.
	Label string `json:"label"`
	// AfterCall is set when IP is a return address, so the frame's code is
	// the call before it (IP-1) rather than the instruction at IP: what a
	// symbolizer looks up.
	AfterCall bool `json:"after_call"`
}

// StackTrace is a walk's frames, and how many it left out past its limit.
type StackTrace struct {
	Frames    []StackFrame `json:"frames"`
	Truncated int          `json:"truncated"`
}

// RecoveredFrame is a frame paired with the sparse register values
// recovered for it, and the base its function's frame-relative locals are
// addressed from.
type RecoveredFrame struct {
	Frame     StackFrame        `json:"frame"`
	Registers map[string]uint64 `json:"registers"`
	FrameBase *uint64           `json:"frame_base"`
}

// RecoveredStackTrace is a stack trace with the registers recovered for
// every frame.
type RecoveredStackTrace struct {
	Frames    []RecoveredFrame `json:"frames"`
	Truncated int              `json:"truncated"`
}

// StackTrace is the frames alone, for hosts that only render the walk.
func (r RecoveredStackTrace) StackTrace() StackTrace {
	frames := make([]StackFrame, len(r.Frames))
	for i, frame := range r.Frames {
		frames[i] = frame.Frame
	}
	return StackTrace{Frames: frames, Truncated: r.Truncated}
}

// ImageProvider gives the PE image of a module as the dump maps it.
type ImageProvider interface {
	ModuleImage(module *guest.ModuleInfo) (*pe.PeImage, error)
}

// MemoryImages is the default ImageProvider: each module's image read on
// demand from memory (pe.OpenPeImage), opened once per module base. It is
// safe for concurrent use.
type MemoryImages struct {
	memory base.MemoryReader
	mu     sync.Mutex
	images map[base.VirtAddr]*pe.PeImage
}

// NewMemoryImages is a MemoryImages over memory.
func NewMemoryImages(memory base.MemoryReader) *MemoryImages {
	return &MemoryImages{memory: memory, images: make(map[base.VirtAddr]*pe.PeImage)}
}

// ModuleImage opens (once) the image mapped at the module's base. A failure
// is not remembered, so a later call asks the memory again.
func (m *MemoryImages) ModuleImage(module *guest.ModuleInfo) (*pe.PeImage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if image, ok := m.images[module.BaseAddress]; ok {
		return image, nil
	}
	image, err := pe.OpenPeImage(m.memory, module.BaseAddress)
	if err != nil {
		return nil, err
	}
	m.images[module.BaseAddress] = image
	return image, nil
}

// ImageFetch is how far an OnDiskImageFunc may go to find an image
// (ntoseye's ImageFetch).
type ImageFetch int

const (
	// FetchCacheOnly asks for an image already at hand (a local cache),
	// when a module is first used: its unwind tables then cost no memory
	// reads. Nothing should be downloaded.
	FetchCacheOnly ImageFetch = iota
	// FetchDownload asks for the image because memory could not answer:
	// the module's headers are unreadable (a triage dump), or its
	// .pdata/.xdata is paged out where the walk needs it. The hook may
	// fetch it (from a symbol server).
	FetchDownload
)

// OnDiskImageFunc is the hook for a module's complete on-disk image
// (ntoseye's module_image_on_disk / upgrade_module_image): mapped is the
// image read from memory, or nil when its headers are unreadable. It returns
// nil when it has none. The returned image must be the file the module was
// loaded from: with mapped, its headers should match mapped's
// (pe.HeadersMatchRelocated); without, match the module's TimeDateStamp and
// Size. Use pe.PeImageFromFileBytes to lay a file out by RVA.
type OnDiskImageFunc func(module *guest.ModuleInfo, mapped *pe.PeImage, fetch ImageFetch) *pe.PeImage

// DynamicFunctions are a process's dynamic function tables (JIT code's
// RtlAddFunctionTable entries): the entry covering address and the base its
// RVAs count from. *userdump.UserDumpInfo implements it.
type DynamicFunctions interface {
	DynamicFunction(address uint64) (uint64, userdump.DynamicFunction, bool)
}

// ForeignImage is an image no module list names, mapped in the walked
// address space (in ntoseye, the Windows hypervisor's, named from memory on
// a root none of NT's). Its frames are labeled and unwound like a module's,
// but the walk treats it as the only code there: a scan takes only return
// addresses inside it, and an unwind that leaves it has passed the stack's
// base.
type ForeignImage struct {
	Module guest.ModuleInfo
	// FunctionStarts are the RVAs its functions begin at, sorted (see
	// amd64.FunctionStarts). With them, a frame whose unwind data is not
	// mapped is unwound by its function's prolog.
	FunctionStarts []uint32
	// StackEntries are the RVAs, sorted, of the functions a stack starts at
	// (the hypervisor's VM-exit entry points): the walk ends in one.
	StackEntries []uint32
}

// functionAt is the function containing rva, as [start, end): from the
// closest start at or below it to the next start (or the end of the address
// space when there is none). ok=false below every start.
func (f *ForeignImage) functionAt(rva uint32) (start, end uint32, ok bool) {
	next := 0
	for next < len(f.FunctionStarts) && f.FunctionStarts[next] <= rva {
		next++
	}
	if next == 0 {
		return 0, 0, false
	}
	start, end = f.FunctionStarts[next-1], ^uint32(0)
	if next < len(f.FunctionStarts) {
		end = f.FunctionStarts[next]
	}
	return start, end, true
}

// inStackEntry reports whether rva is in the code of a stack's entry
// point: no function starts between the entry and it.
func (f *ForeignImage) inStackEntry(rva uint32) bool {
	start, _, ok := f.functionAt(rva)
	if !ok {
		return false
	}
	for _, entry := range f.StackEntries {
		if entry == start {
			return true
		}
	}
	return false
}

// StackRange is an inclusive range of stack addresses.
type StackRange struct {
	Low, High uint64
}

func (r StackRange) contains(address uint64) bool { return r.Low <= address && address <= r.High }

// Walker walks stacks of one address space. Arch, Memory and Modules are
// required; the rest is optional. A Walker may be reused for many walks and
// used concurrently; each walk has its own stack and image caches.
type Walker struct {
	Arch arch.Arch
	// Memory reads the walked address space: the stack, and code no module
	// holds.
	Memory base.MemoryReader
	// Modules are the loaded modules (kernel modules first, as ntoseye
	// looks an address up, then the process's); the first holding an
	// address is its module.
	Modules []guest.ModuleInfo
	// Images gives module images; nil means NewMemoryImages(Memory),
	// created on first use.
	Images ImageProvider
	// OnDisk is the hook for a module's complete on-disk image; nil when
	// there is none.
	OnDisk OnDiskImageFunc
	// Dynamic are the process's dynamic function tables; nil when none.
	Dynamic DynamicFunctions
	// Foreign is an image no module list names (see ForeignImage).
	Foreign *ForeignImage
	// ProcessorStacks are, per processor, the stacks an sp on it can hold
	// (its current thread's kernel stack, its ISR, DPC and exception
	// stacks): an unwind that moves sp down from one to another of the
	// same processor's switched stacks rather than went wrong. ntoseye
	// reads them from the PRCBs by PDB layout; without them only a machine
	// frame may move sp down.
	ProcessorStacks [][]StackRange
	// ExecutablePage, for a kernel target that can walk page tables,
	// reports whether address is in a mapped, executable page: a return
	// address the unwind found outside every module is accepted there when
	// a call precedes it (JIT code without function tables).
	ExecutablePage func(address uint64) bool

	once    sync.Once
	images  ImageProvider
	mu      sync.Mutex
	exports map[base.VirtAddr]*pe.ImageExports
}

func (w *Walker) imageProvider() ImageProvider {
	w.once.Do(func() {
		w.images = w.Images
		if w.images == nil {
			w.images = NewMemoryImages(w.Memory)
		}
	})
	return w.images
}

// ownedModule is the module an address is in: one of Walker.Modules (index
// is its position) or the foreign image (index -1).
type ownedModule struct {
	info  *guest.ModuleInfo
	index int
}

// moduleForAddress is the module holding address.
func (w *Walker) moduleForAddress(address uint64) (ownedModule, bool) {
	for i := range w.Modules {
		if w.Modules[i].ContainsAddress(base.VirtAddr(address)) {
			return ownedModule{&w.Modules[i], i}, true
		}
	}
	if w.Foreign != nil && w.Foreign.Module.ContainsAddress(base.VirtAddr(address)) {
		return ownedModule{&w.Foreign.Module, -1}, true
	}
	return ownedModule{}, false
}

// Unwinder is how the Windows code of one architecture unwinds: the formats
// of its exception directory (.pdata and .xdata) and the frames its kernel
// leaves, which the Windows ABI defines per architecture. The walk asks the
// target's unwinder, and never names an architecture itself. (ntoseye's
// trait Unwinder; context_switch_frame, which needs KTHREAD by PDB layout,
// is not ported.)
type Unwinder interface {
	// UnwindOnce steps context to its caller's frame. Registers the caller
	// cannot rely on (volatile across a call) come back unknown.
	UnwindOnce(tracer *stackTracer, context *archunwind.FrameRegisters) archunwind.Unwound
	// FrameBase is the address the PDB's frame-relative locations of the
	// function at context's program counter are counted from.
	FrameBase(tracer *stackTracer, context *archunwind.FrameRegisters) (uint64, bool)
	// CodeMachineAt is the instruction set of the code at address, which
	// picks how its frame unwinds.
	CodeMachineAt(tracer *stackTracer, address uint64) base.CodeMachine
}

// unwinderFor is the unwinder for a's Windows code.
func unwinderFor(a arch.Arch) Unwinder {
	if a == arch.Arm64 {
		return arm64Unwinder{}
	}
	return amd64Unwinder{}
}

// registerSynonyms are a's (shown, other) register name pairs.
func registerSynonyms(a arch.Arch) [][2]string {
	if a == arch.Arm64 {
		return arm64.RegisterSynonyms[:]
	}
	return amd64.RegisterSynonyms[:]
}

// otherRegisterName is the other name of a register that has two (ARM64's
// x29 is fp).
func otherRegisterName(a arch.Arch, name string) (string, bool) {
	for _, pair := range registerSynonyms(a) {
		if name == pair[1] {
			return pair[0], true
		}
		if name == pair[0] {
			return pair[1], true
		}
	}
	return "", false
}

// FrameRegistersFromLookup is the context of a stopped frame whose
// registers lookup answers by name, a register it lacks under its own name
// taken by its other one (ARM64's x29 as fp). (ntoseye's
// FrameRegisters::from_lookup.)
func FrameRegistersFromLookup(a arch.Arch, lookup func(name string) (uint64, bool)) archunwind.FrameRegisters {
	pc, _ := lookup(a.PcRegister())
	sp, _ := lookup(a.SpRegister())
	context := archunwind.NewFrameRegisters(a.CodeMachine(), pc, sp)
	for slot, name := range a.EncodedRegisters() {
		if slot >= len(context.Regs) {
			break
		}
		if value, ok := lookup(name); ok {
			context.Regs[slot] = archunwind.Known(value)
		} else if other, ok := otherRegisterName(a, name); ok {
			if value, ok := lookup(other); ok {
				context.Regs[slot] = archunwind.Known(value)
			}
		}
	}
	return context
}

// NamedValues are every register context knows, under each name a host may
// ask for it by. (ntoseye's FrameRegisters::named_values.)
func NamedValues(a arch.Arch, context *archunwind.FrameRegisters) map[string]uint64 {
	values := make(map[string]uint64)
	for register, name := range a.EncodedRegisters() {
		value, ok := context.Get(uint8(register))
		if !ok {
			continue
		}
		values[name] = value
		if other, ok := otherRegisterName(a, name); ok {
			values[other] = value
		}
	}
	values[a.PcRegister()] = context.PC
	values[a.SpRegister()] = context.SP
	return values
}

// suppliedValues are the registers values names, under every name of the
// map whose bytes they wholly supply (a synonym's too), as ntoseye's
// RegisterMap::supplied_values; a name the map lacks is dropped.
func suppliedValues(a arch.Arch, values map[string]uint64) map[string]uint64 {
	registerMap := a.RegisterMap()
	size := 0
	for _, register := range registerMap.Registers() {
		size = max(size, register.Offset+register.Size)
	}
	data := make([]byte, size)
	supplied := make([]bool, size)
	for name, value := range values {
		name = strings.ToLower(name)
		info, ok := registerMap.Info(name)
		if !ok || info.Size > 8 {
			continue
		}
		if registerMap.WriteU64(name, data, value) == nil {
			for i := info.Offset; i < info.Offset+info.Size; i++ {
				supplied[i] = true
			}
		}
	}
	out := make(map[string]uint64)
	for name, value := range registerMap.ToMap(data) {
		info, ok := registerMap.Info(name)
		if !ok || info.Size == 0 {
			continue
		}
		all := true
		for i := info.Offset; i < info.Offset+info.Size; i++ {
			all = all && supplied[i]
		}
		if all {
			out[name] = value
		}
	}
	return out
}

// StackTraceFromContext walks from a raw CONTEXT record of the walker's
// architecture (a minidump thread's, an exception's, a kernel dump's): the
// registers it records, per its ContextFlags, are the first frame's.
func (w *Walker) StackTraceFromContext(context []byte, limit int) RecoveredStackTrace {
	return w.buildFromValues(w.Arch.ContextRegisters(context), limit)
}

// StackTraceFromValues walks from a sparse register context, by name (rip,
// rsp, rbp, ...). A register the context lacks stays unknown to the
// unwinder and absent from frame 0, rather than reading zero: a frame that
// unwinds through an unknown frame pointer falls back to scanning instead
// of following a false one. (ntoseye's
// build_stacktrace_with_register_values.)
func (w *Walker) StackTraceFromValues(values map[string]uint64, limit int) RecoveredStackTrace {
	return w.buildFromValues(suppliedValues(w.Arch, values), limit)
}

// buildFromValues walks from values, the registers known at the innermost
// frame, as the register map names them; absent registers are unknown.
func (w *Walker) buildFromValues(values map[string]uint64, limit int) RecoveredStackTrace {
	context := FrameRegistersFromLookup(w.Arch, func(name string) (uint64, bool) {
		value, ok := values[name]
		return value, ok
	})
	return w.StackTraceSeeded(context, SourceCurrent, limit, values)
}

// FrameBaseForValues is the frame-relative local base for a sparse register
// context: the first frame of a recovered trace's, without walking.
func (w *Walker) FrameBaseForValues(values map[string]uint64) (uint64, bool) {
	context := FrameRegistersFromLookup(w.Arch, lookupIn(w.Arch, values))
	return newStackTracer(w).frameBaseFor(&context)
}

// ReturnAddressForValues is the caller's instruction pointer for a sparse
// register context: WinDbg's $ra. One unwind step; ok=false when it could
// not produce a return address.
func (w *Walker) ReturnAddressForValues(values map[string]uint64) (uint64, bool) {
	lookup := lookupIn(w.Arch, values)
	if _, ok := lookup(w.Arch.PcRegister()); !ok {
		return 0, false
	}
	context := FrameRegistersFromLookup(w.Arch, lookup)
	switch newStackTracer(w).unwindOnce(&context).Kind {
	case archunwind.Frame, archunwind.Prolog:
		return context.PC, context.PC != 0
	}
	return 0, false
}

// lookupIn looks a register up in values by name, case-insensitively, or
// by its other name (ntoseye's lookup_register, less sub-registers).
func lookupIn(a arch.Arch, values map[string]uint64) func(string) (uint64, bool) {
	direct := func(name string) (uint64, bool) {
		if value, ok := values[name]; ok {
			return value, true
		}
		for candidate, value := range values {
			if strings.EqualFold(candidate, name) {
				return value, true
			}
		}
		return 0, false
	}
	return func(name string) (uint64, bool) {
		name = strings.ToLower(name)
		if value, ok := direct(name); ok {
			return value, true
		}
		if other, ok := otherRegisterName(a, name); ok {
			return direct(other)
		}
		return 0, false
	}
}

// Label names address without symbols: module!Export+0xoff when an export
// of its module precedes it in an executable section, module+0xoff in a
// module, else the address in hex. The module is its short name.
func (w *Walker) Label(address uint64) string {
	module, ok := w.moduleForAddress(address)
	if !ok {
		return fmt.Sprintf("%#x", address)
	}
	rva := address - uint64(module.info.BaseAddress)
	if name, offset, ok := w.exportAt(module, uint32(rva)); ok {
		if offset == 0 {
			return module.info.ShortName + "!" + name
		}
		return fmt.Sprintf("%s!%s+%#x", module.info.ShortName, name, offset)
	}
	return fmt.Sprintf("%s+%#x", module.info.ShortName, rva)
}

// exportAt is the export at or below rva in its module, when rva is in an
// executable section and the module's export table reads.
func (w *Walker) exportAt(module ownedModule, rva uint32) (string, uint32, bool) {
	image, err := w.imageProvider().ModuleImage(module.info)
	if err != nil {
		return "", 0, false
	}
	headers, err := image.DecodeHeaders()
	if err != nil {
		return "", 0, false
	}
	executable := false
	for _, r := range pe.ExecutableRanges(headers) {
		executable = executable || (r.Start <= rva && rva < r.End)
	}
	if !executable {
		return "", 0, false
	}
	w.mu.Lock()
	if w.exports == nil {
		w.exports = make(map[base.VirtAddr]*pe.ImageExports)
	}
	exports, cached := w.exports[module.info.BaseAddress]
	w.mu.Unlock()
	if !cached {
		exports, err = pe.ReadPeExports(image, module.info.BaseAddress)
		if err != nil {
			exports = nil
		}
		w.mu.Lock()
		w.exports[module.info.BaseAddress] = exports
		w.mu.Unlock()
	}
	if exports == nil {
		return "", 0, false
	}
	export, offset, ok := exports.ExportAt(rva)
	if !ok {
		return "", 0, false
	}
	if export.Name != nil {
		return *export.Name, offset, true
	}
	return fmt.Sprintf("Ordinal%d", export.Ordinal), offset, true
}

// describeFrame is the frame at ip/sp with its module, RVA and label.
func (w *Walker) describeFrame(context *archunwind.FrameRegisters, source FrameSource) StackFrame {
	frame := StackFrame{
		IP:           context.PC,
		SP:           context.SP,
		Source:       source,
		MachineFrame: context.MachineFrame,
		AfterCall:    context.AfterCall,
		Label:        w.Label(context.PC),
	}
	if module, ok := w.moduleForAddress(context.PC); ok {
		if module.index >= 0 {
			index := module.index
			frame.ModuleIndex = &index
		}
		name := module.info.Name
		frame.Module = &name
		rva := uint32(context.PC - uint64(module.info.BaseAddress))
		frame.RVA = &rva
	}
	return frame
}

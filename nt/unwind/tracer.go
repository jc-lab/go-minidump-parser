package unwind

// A walk's reads: the stack page cache, the module image cache (in-memory
// or on-disk), and the fallback scan for return addresses. Ported from
// ntoseye's src/nt/unwind/tracer.rs.

import (
	"errors"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	archunwind "github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// stackScanBytes is how far above its start the scan looks for return
// addresses.
const stackScanBytes = 0x1000

// cachedModule is a module's image as the walk reads it.
type cachedModule struct {
	info  *guest.ModuleInfo
	image *pe.PeImage
	// executableRanges are the RVA ranges of its executable sections (what
	// a scan candidate must be in).
	executableRanges []pe.RvaRange
	// layout says which instruction set each part of the image is, and
	// where each one's runtime functions are; nil for a machine the walk
	// does not know.
	layout *pe.CodeLayout
}

func newCachedModule(info *guest.ModuleInfo, image *pe.PeImage) *cachedModule {
	module := &cachedModule{info: info, image: image}
	if headers, err := image.DecodeHeaders(); err == nil {
		module.executableRanges = pe.ExecutableRanges(headers)
	}
	if layout, ok := image.CodeLayout(); ok {
		module.layout = layout
	}
	return module
}

// stackPage is a stack page a walk read. A user-mode minidump may hold only
// part of a page (a stack is captured from its stack pointer up).
type stackPage struct {
	bytes []byte
	// valid says which bytes were read; nil when all were.
	valid []bool
}

// stackTracer is one walk's state (ntoseye's StackTracer): its caches of
// stack pages and module images.
type stackTracer struct {
	walker *Walker
	// modules by base; nil is a module whose image could not be had.
	modules map[base.VirtAddr]*cachedModule
	// stackPages are the stack pages read during this walk, by page
	// address; nil is a page the memory refused.
	stackPages map[uint64]*stackPage
}

func newStackTracer(walker *Walker) *stackTracer {
	return &stackTracer{
		walker:     walker,
		modules:    make(map[base.VirtAddr]*cachedModule),
		stackPages: make(map[uint64]*stackPage),
	}
}

func (t *stackTracer) unwinder() Unwinder { return unwinderFor(t.walker.Arch) }

// unwindOnce steps context to its caller's frame, by the target's unwinder.
func (t *stackTracer) unwindOnce(context *archunwind.FrameRegisters) archunwind.Unwound {
	context.MachineFrame = nil
	return t.unwinder().UnwindOnce(t, context)
}

// frameBaseFor is the stack base PDB frame-relative locations are
// addressed from for the function containing context's program counter.
func (t *stackTracer) frameBaseFor(context *archunwind.FrameRegisters) (uint64, bool) {
	return t.unwinder().FrameBase(t, context)
}

// codeMachineAt is the instruction set of the code at address, which picks
// the unwinder for its frame.
func (t *stackTracer) codeMachineAt(address uint64) base.CodeMachine {
	return t.unwinder().CodeMachineAt(t, address)
}

// switchedStacks reports whether an unwind from sp from to to moved between
// two stacks of one processor: its current thread's kernel stack and the
// stacks of its own that interrupts and DPCs run on. A function that
// switches to one of those (ARM64's KxSwitchStackAndPlayInterrupt) restores
// the sp it saved in a register, which can be anywhere below.
func (t *stackTracer) switchedStacks(from, to uint64) bool {
	for _, stacks := range t.walker.ProcessorStacks {
		fromIndex, toIndex := -1, -1
		for i, stack := range stacks {
			if fromIndex < 0 && stack.contains(from) {
				fromIndex = i
			}
			if toIndex < 0 && stack.contains(to) {
				toIndex = i
			}
		}
		if fromIndex >= 0 && toIndex >= 0 && fromIndex != toIndex {
			return true
		}
	}
	return false
}

// StackU64 is a stack slot, from the per-walk page cache.
func (t *stackTracer) StackU64(address uint64) (uint64, bool) {
	var bytes [8]byte
	if !t.stackBytes(address, bytes[:]) {
		return 0, false
	}
	return base.ReadU64(bytes[:], 0), true
}

// TrapFrame would decode the KTRAP_FRAME at address, which needs the
// build's layout from its PDB: not available here.
func (t *stackTracer) TrapFrame(uint64) (archunwind.FrameRegisters, bool) {
	return archunwind.FrameRegisters{}, false
}

// stackPointer is a pointer-sized stack slot, as wide as the walked
// architecture's pointers.
func (t *stackTracer) stackPointer(address uint64) (uint64, bool) {
	size := int(t.walker.Arch.PointerSize())
	var bytes [8]byte
	if !t.stackBytes(address, bytes[:size]) {
		return 0, false
	}
	return uint64(t.walker.Arch.DecodePointer(bytes[:])), true
}

// stackBytes fills bytes with the stack at address, from the per-walk page
// cache.
func (t *stackTracer) stackBytes(address uint64, bytes []byte) bool {
	const pageSize = base.PageSize
	done := 0
	for done < len(bytes) {
		at := address + uint64(done)
		if at < address {
			return false
		}
		page := at &^ (pageSize - 1)
		offset := int(at - page)
		take := min(len(bytes)-done, int(pageSize)-offset)
		cached, ok := t.stackPages[page]
		if !ok {
			cached = t.readStackPage(page)
			t.stackPages[page] = cached
		}
		if cached == nil {
			return false
		}
		if cached.valid != nil {
			for _, valid := range cached.valid[offset : offset+take] {
				if !valid {
					return false
				}
			}
		}
		copy(bytes[done:done+take], cached.bytes[offset:offset+take])
		done += take
	}
	return true
}

// readStackPage reads the page at page, keeping the parts a user-mode
// minidump captured of it; nil when none of it reads.
func (t *stackTracer) readStackPage(page uint64) *stackPage {
	bytes, valid := readPageChunks(t.walker.Memory, page, int(base.PageSize))
	some, all := false, true
	for _, v := range valid {
		some = some || v
		all = all && v
	}
	if !some {
		return nil
	}
	cached := &stackPage{bytes: bytes}
	if !all {
		cached.valid = valid
	}
	return cached
}

// readPageChunks reads length bytes at start, which lie in one page,
// preserving holes in valid (ntoseye's read_page_chunks, for one page). A
// user-mode minidump captures memory at byte granularity: a read that stops
// at memory it did not capture (base.ErrNotCaptured) keeps the bytes before
// the hole and reads on from where the capture resumes.
func readPageChunks(memory base.MemoryReader, start uint64, length int) ([]byte, []bool) {
	data := make([]byte, length)
	valid := make([]bool, length)
	from := 0
	for from < length {
		err := memory.ReadVirtual(base.VirtAddr(start+uint64(from)), data[from:])
		if err == nil {
			for i := from; i < length; i++ {
				valid[i] = true
			}
			break
		}
		var fault *base.Error
		if !errors.As(err, &fault) || fault.Kind != base.KindNotCaptured {
			break
		}
		within := func(at uint64) (int, bool) {
			if at < start || at-start > uint64(length) {
				return 0, false
			}
			return int(at - start), true
		}
		readTo, ok := within(fault.Address)
		if !ok {
			readTo = from
		}
		readTo = max(readTo, from)
		for i := from; i < readTo; i++ {
			valid[i] = true
		}
		if fault.Resumes == nil {
			break
		}
		next, ok := within(*fault.Resumes)
		if !ok || next <= readTo || next >= length {
			break
		}
		from = next
	}
	return data, valid
}

// scanned is a return address a stack scan found, at sp.
type scanned struct {
	sp, ip uint64
}

// scanStack scans the stack from startRsp up for return addresses not in
// seen, at most limit.
func (t *stackTracer) scanStack(startRsp uint64, seen map[uint64]bool, limit int) []scanned {
	var frames []scanned
	// A stale copy of a return address (a spill slot, a frame since
	// popped) is no second frame: each address is listed once.
	found := make(map[uint64]bool)
	failures := 0
	if limit == 0 {
		return frames
	}
	slotSize := int(t.walker.Arch.PointerSize())
	for slot := range stackScanBytes / slotSize {
		if len(frames) >= limit || failures >= 32 {
			break
		}
		sp := saturatingAdd(startRsp, uint64(slot*slotSize))
		potentialIP, ok := t.stackPointer(sp)
		if !ok {
			failures++
			continue
		}
		failures = 0
		if seen[potentialIP] || found[potentialIP] || !t.isExecutableAddress(potentialIP) {
			continue
		}
		// On a root none of NT's (the hypervisor's), NT's modules are not
		// mapped: an NT address on its stack is a guest's value, and only
		// its own image holds return addresses.
		if foreign := t.walker.Foreign; foreign != nil {
			start := uint64(foreign.Module.BaseAddress)
			if potentialIP < start || potentialIP >= start+uint64(foreign.Module.Size) {
				continue
			}
		}
		// A pointer into code is no return address unless a call precedes
		// it: a function pointer, a code address in data, or a value that
		// just lands in an image's code.
		if !t.followsCall(potentialIP) {
			continue
		}
		found[potentialIP] = true
		frames = append(frames, scanned{sp: sp, ip: potentialIP})
	}
	return frames
}

// isExecutableAddress reports whether address is in an executable section
// of its module, or, outside every module, in code a dynamic function table
// describes.
func (t *stackTracer) isExecutableAddress(address uint64) bool {
	module := t.moduleContaining(address)
	if module == nil {
		_, _, ok := t.dynamicFunction(address)
		return ok
	}
	rva := uint32(address - uint64(module.info.BaseAddress))
	for _, r := range module.executableRanges {
		if rva >= r.Start && rva < r.End {
			return true
		}
	}
	return false
}

// isReturnAddress reports whether a return address the unwind found is
// code: by isExecutableAddress, or, outside every module, in a page
// Walker.ExecutablePage says is mapped executable and just after a call.
// JIT-compiled code is there, and .NET Framework's has no tables to read.
// The call is what tells a return address from any other pointer into such
// a page. The stack scan keeps to the strict test, which needs no page walk
// for each slot it reads.
func (t *stackTracer) isReturnAddress(address uint64) bool {
	if t.isExecutableAddress(address) {
		return true
	}
	if t.walker.ExecutablePage == nil || t.moduleContaining(address) != nil || !t.walker.ExecutablePage(address) {
		return false
	}
	return t.followsCall(address)
}

// longestCall is the longest call endsInCall reads.
const longestCall = 7

// followsCall reports whether the instruction before address is a call:
// what a return address follows. A module's code is read through its
// cached image, which fetches each block once for the walk, rather than off
// the memory for each of the stack scan's candidates.
func (t *stackTracer) followsCall(address uint64) bool {
	if address < longestCall {
		return false
	}
	start := address - longestCall
	var before []byte
	if module := t.moduleContaining(start); module != nil {
		bytes, ok := module.image.Read(int(start-uint64(module.info.BaseAddress)), longestCall)
		if !ok {
			return false
		}
		before = bytes
	} else {
		buf := make([]byte, longestCall)
		if t.walker.Memory.ReadVirtual(base.VirtAddr(start), buf) != nil {
			return false
		}
		before = buf
	}
	return endsInCall(t.codeMachineAt(address), before)
}

// endsInCall reports whether before, the bytes before an address, end in a
// call instruction of machine (ntoseye's InstructionSet::ends_in_call).
func endsInCall(machine base.CodeMachine, before []byte) bool {
	if machine == base.CodeMachineArm64 {
		return arm64EndsInCall(before)
	}
	return x86EndsInCall(before)
}

// x86EndsInCall: call rel32, or an indirect call through a register or
// memory (ff /2, with an optional REX).
func x86EndsInCall(before []byte) bool {
	n := len(before)
	if n >= 5 && before[n-5] == 0xe8 {
		return true
	}
	for length := 2; length <= 7; length++ {
		if n < length {
			continue
		}
		tail := before[n-length:]
		var modrm byte
		switch {
		case len(tail) >= 3 && (tail[0] == 0x41 || tail[0] == 0x48 || tail[0] == 0x49) && tail[1] == 0xff:
			modrm = tail[2]
		case tail[0] == 0xff:
			modrm = tail[1]
		default:
			continue
		}
		if (modrm>>3)&7 == 2 {
			return true
		}
	}
	return false
}

// arm64EndsInCall: the four bytes before are BL, BLR, or a pointer-
// authenticated BLRAA/BLRAAZ/BLRAB/BLRABZ. (Ported ahead of the ARM64
// unwinder, which the scan needs it for.)
func arm64EndsInCall(before []byte) bool {
	if len(before) < 4 {
		return false
	}
	word := base.ReadU32(before, len(before)-4)
	return word&0xfc00_0000 == 0x9400_0000 || // BL
		word&0xffff_fc1f == 0xd63f_0000 || // BLR
		word&0xffff_f81f == 0xd63f_081f || // BLRAAZ, BLRABZ
		word&0xffff_f800 == 0xd73f_0800 // BLRAA, BLRAB
}

// moduleContaining is the cached module holding address, loading it on
// first use; nil when no module holds it or its image cannot be had.
func (t *stackTracer) moduleContaining(address uint64) *cachedModule {
	module, ok := t.walker.moduleForAddress(address)
	if !ok {
		return nil
	}
	return t.ensureModuleLoaded(module)
}

// moduleCode is the cached image of the module containing address and its
// code layout (the module must already be loaded).
func (t *stackTracer) moduleCode(address uint64) (*pe.PeImage, *pe.CodeLayout, bool) {
	module, ok := t.walker.moduleForAddress(address)
	if !ok {
		return nil, nil, false
	}
	cached := t.modules[module.info.BaseAddress]
	if cached == nil {
		return nil, nil, false
	}
	return cached.image, cached.layout, true
}

// atForeignStackBase reports whether context is at an entry point of the
// foreign image where its stacks begin.
func (t *stackTracer) atForeignStackBase(context *archunwind.FrameRegisters) bool {
	foreign := t.walker.Foreign
	if foreign == nil || len(foreign.StackEntries) == 0 || context.PC < uint64(foreign.Module.BaseAddress) {
		return false
	}
	rva := context.PC - uint64(foreign.Module.BaseAddress)
	return rva <= 0xffff_ffff && foreign.inStackEntry(uint32(rva))
}

// isForeignImage reports whether info is the walk's foreign image, whose
// file no symbol server has.
func (t *stackTracer) isForeignImage(info *guest.ModuleInfo) bool {
	return t.walker.Foreign != nil && t.walker.Foreign.Module.BaseAddress == info.BaseAddress
}

// upgradeModuleImage replaces a module's holed in-memory image with the
// complete on-disk one, by Walker.OnDisk with FetchDownload. It reports
// whether the cache now holds a complete image: false when the image is
// already complete or the hook has none, and the caller then degrades to a
// stack scan.
func (t *stackTracer) upgradeModuleImage(address uint64) bool {
	module, ok := t.walker.moduleForAddress(address)
	if !ok || t.walker.OnDisk == nil {
		return false
	}
	// The foreign image's file was looked for when it was loaded.
	if t.isForeignImage(module.info) {
		return false
	}
	cached := t.modules[module.info.BaseAddress]
	if cached == nil || cached.image.IsComplete() {
		return false
	}
	disk := t.walker.OnDisk(module.info, cached.image, FetchDownload)
	if disk == nil {
		return false
	}
	t.modules[module.info.BaseAddress] = newCachedModule(module.info, disk)
	return true
}

func (t *stackTracer) ensureModuleLoaded(module ownedModule) *cachedModule {
	key := module.info.BaseAddress
	if cached, ok := t.modules[key]; ok {
		return cached
	}
	image, err := t.walker.imageProvider().ModuleImage(module.info)
	if err != nil {
		image = nil
		// A triage dump has no PE headers: the hook may have the file by
		// the module list's metadata.
		if t.walker.OnDisk != nil {
			image = t.walker.OnDisk(module.info, nil, FetchDownload)
		}
		if image == nil {
			t.modules[key] = nil
			return nil
		}
	}
	// The module's on-disk image, when one is at hand, has the guest's
	// unwind tables, relocation-free, and costs no memory reads.
	if t.walker.OnDisk != nil && !image.IsComplete() {
		if disk := t.walker.OnDisk(module.info, image, FetchCacheOnly); disk != nil {
			image = disk
		}
	}
	cached := newCachedModule(module.info, image)
	t.modules[key] = cached
	return cached
}

// dynamicFunction is the entry of the dynamic function tables covering
// address, with its table's base: unwind data for code no module holds,
// such as JIT-compiled code.
func (t *stackTracer) dynamicFunction(address uint64) (uint64, userdump.DynamicFunction, bool) {
	if t.walker.Dynamic == nil {
		return 0, userdump.DynamicFunction{}, false
	}
	return t.walker.Dynamic.DynamicFunction(address)
}

// couldBeReturnAddress reports whether address could hold code: above the
// first 64 KiB, which Windows never maps, and a pointer by its upper bits.
func couldBeReturnAddress(address uint64, a arch.Arch) bool {
	if address < 0x1_0000 {
		return false
	}
	if a == arch.Arm64 {
		return arm64.CouldBePointer(address)
	}
	return amd64.CouldBePointer(address)
}

// returnPopsAddress reports whether a's return pops its address off the
// stack (AMD64), rather than taking it from a link register (ARM64).
func returnPopsAddress(a arch.Arch) bool { return a != arch.Arm64 }

func saturatingAdd(a, b uint64) uint64 {
	if sum := a + b; sum >= a {
		return sum
	}
	return ^uint64(0)
}

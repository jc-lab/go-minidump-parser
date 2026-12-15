package unwind

import (
	"encoding/binary"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	archunwind "github.com/jc-lab/go-minidump-parser/arch/unwind"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// flatMemory is memory holding bytes from start; every other address is
// unreadable (ntoseye's session_over_memory).
type flatMemory struct {
	start uint64
	bytes []byte
}

func (m flatMemory) ReadVirtual(address base.VirtAddr, buf []byte) error {
	at := uint64(address)
	if at < m.start || at-m.start >= uint64(len(m.bytes)) {
		return base.BadVirtualAddress(at)
	}
	n := copy(buf, m.bytes[at-m.start:])
	if n < len(buf) {
		return base.BadVirtualAddress(at + uint64(n))
	}
	return nil
}

const (
	// image is where the fixture image is loaded, and stack the stack page
	// after it.
	image     uint64 = 0x1_4000_0000
	imageSize        = 0x3000
	stack            = image + imageSize
	// framed is a function that sets up rbp as its frame pointer, and
	// caller its caller.
	framed uint32 = 0x1100
	caller uint32 = 0x1200
	// framedRip is inside framed's body, past its prolog.
	framedRip = image + uint64(framed) + 0x10
	// returnAddress is the call site in caller that framed returns to.
	returnAddress = image + uint64(caller) + 0x10
	framedRsp     = stack + 0x800
	framedRbp     = stack + 0x820
	// callerRbp is what framed pushed from its caller's rbp.
	callerRbp = stack + 0x900
)

func put(buf []byte, at int, bytes []byte) { copy(buf[at:], bytes) }

func le16(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
func le64(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

// framePointerImage is an AMD64 image whose .pdata covers framed (prolog
// push rbp; mov rbp, rsp, unwound through UWOP_SET_FPREG) and caller (no
// prolog).
func framePointerImage() []byte {
	img := make([]byte, imageSize)
	peAt := 0x80
	put(img, 0, []byte("MZ"))
	put(img, 0x3c, le32(uint32(peAt)))
	put(img, peAt, []byte("PE\x00\x00"))
	put(img, peAt+4, le16(0x8664))
	put(img, peAt+6, le16(2))
	put(img, peAt+20, le16(240))
	optional := peAt + 24
	put(img, optional, le16(0x20b))
	put(img, optional+32, le32(0x1000))
	put(img, optional+36, le32(0x200))
	put(img, optional+56, le32(imageSize))
	put(img, optional+60, le32(0x1000))
	put(img, optional+108, le32(16))
	// Data directory 3: the exception table (two RUNTIME_FUNCTIONs).
	put(img, optional+112+3*8, le32(0x2000))
	put(img, optional+112+3*8+4, le32(24))
	sections := optional + 240
	for index, section := range []struct {
		name            string
		rva             uint32
		characteristics uint32
	}{
		{".text\x00\x00\x00", 0x1000, 0x6000_0020},
		{".rdata\x00\x00", 0x2000, 0x4000_0040},
	} {
		header := sections + 40*index
		put(img, header, []byte(section.name))
		put(img, header+8, le32(0x1000))
		put(img, header+12, le32(section.rva))
		put(img, header+16, le32(0x1000))
		put(img, header+20, le32(section.rva))
		put(img, header+36, le32(section.characteristics))
	}
	for i := 0x1000; i < 0x2000; i++ {
		img[i] = 0xcc
	}
	// The call framed that returnAddress follows.
	call := int(caller) + 0x10 - 5
	img[call] = 0xe8
	put(img, call+1, le32(uint32(int32(framed)-int32(call+5))))
	for index, function := range []struct{ begin, unwindInfo uint32 }{{framed, 0x2100}, {caller, 0x2110}} {
		entry := 0x2000 + 12*index
		put(img, entry, le32(function.begin))
		put(img, entry+4, le32(function.begin+0x80))
		put(img, entry+8, le32(function.unwindInfo))
	}
	// Version 1, a 4-byte prolog, two codes, frame register rbp at offset
	// 0; codes: UWOP_SET_FPREG at 4, UWOP_PUSH_NONVOL rbp at 1.
	put(img, 0x2100, []byte{0x01, 0x04, 0x02, 0x05, 0x04, 0x03, 0x01, 0x50})
	put(img, 0x2110, []byte{0x01, 0x00, 0x00, 0x00})
	return img
}

// framePointerWalker is the fixture image and a stack where framed runs
// with its frame at framedRbp, called from caller, which is the thread's
// first frame.
func framePointerWalker() *Walker {
	return framePointerWalkerWith([][2]uint64{{8, returnAddress}})
}

// framePointerWalkerWith is framePointerWalker with slots (offset from
// framedRbp, value) written above the saved rbp instead of the return
// address.
func framePointerWalkerWith(slots [][2]uint64) *Walker {
	memory := framePointerImage()
	memory = append(memory, make([]byte, 0x2000)...)
	at := func(address uint64) int { return int(address - image) }
	put(memory, at(framedRbp), le64(callerRbp))
	for _, slot := range slots {
		put(memory, at(framedRbp)+int(slot[0]), le64(slot[1]))
	}
	return &Walker{
		Arch:    arch.Amd64,
		Memory:  flatMemory{image, memory},
		Modules: []guest.ModuleInfo{guest.NewModuleInfo("fixture.sys", base.VirtAddr(image), imageSize)},
	}
}

type frameIPSource struct {
	ip     uint64
	source FrameSource
}

type frameIPSPSource struct {
	ip, sp uint64
	source FrameSource
}

func ipSources(trace RecoveredStackTrace) []frameIPSource {
	var frames []frameIPSource
	for _, frame := range trace.Frames {
		frames = append(frames, frameIPSource{frame.Frame.IP, frame.Frame.Source})
	}
	return frames
}

func ipSPSources(trace RecoveredStackTrace) []frameIPSPSource {
	var frames []frameIPSPSource
	for _, frame := range trace.Frames {
		frames = append(frames, frameIPSPSource{frame.Frame.IP, frame.Frame.SP, frame.Frame.Source})
	}
	return frames
}

func checkFrames[T any](t *testing.T, got, want []T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("frames = %#v\nwant     %#v", got, want)
	}
}

func TestAKnownFramePointerUnwindsItsFrame(t *testing.T) {
	walker := framePointerWalker()
	seed := map[string]uint64{"rip": framedRip, "rsp": framedRsp, "rbp": framedRbp}

	trace := walker.StackTraceFromValues(seed, 8)

	checkFrames(t, ipSources(trace), []frameIPSource{
		{framedRip, SourceCurrent},
		{returnAddress, SourceUnwind},
	})
	if rbp, ok := trace.Frames[1].Registers["rbp"]; !ok || rbp != callerRbp {
		t.Errorf("frame 1 rbp = %#x, %v; want %#x", rbp, ok, callerRbp)
	}
	if sp := trace.Frames[1].Frame.SP; sp != framedRbp+16 {
		t.Errorf("frame 1 sp = %#x, want %#x", sp, framedRbp+16)
	}
}

// A context without rbp (the VTL0 state the Windows hypervisor saves)
// cannot unwind a frame-pointer frame; the caller is found by scanning,
// rather than lost to a frame pointer taken as zero.
func TestAnUnknownFramePointerFallsBackToScanning(t *testing.T) {
	walker := framePointerWalker()
	seed := map[string]uint64{"rip": framedRip, "rsp": framedRsp}

	trace := walker.StackTraceFromValues(seed, 8)

	checkFrames(t, ipSources(trace), []frameIPSource{
		{framedRip, SourceCurrent},
		{returnAddress, SourceScan},
	})
}

// A scan lists each return address once: another copy of one higher up (a
// spill slot, a frame since popped) is no second frame.
func TestAScanListsAReturnAddressOnce(t *testing.T) {
	walker := framePointerWalkerWith([][2]uint64{{8, returnAddress}, {0x18, returnAddress}})
	seed := map[string]uint64{"rip": framedRip, "rsp": framedRsp}

	trace := walker.StackTraceFromValues(seed, 8)

	checkFrames(t, ipSources(trace), []frameIPSource{
		{framedRip, SourceCurrent},
		{returnAddress, SourceScan},
	})
}

// A scan skips a code address no call precedes: a function pointer or a
// value that lands in code is no return address.
func TestAScanSkipsCodeNoCallPrecedes(t *testing.T) {
	walker := framePointerWalkerWith([][2]uint64{
		{8, image + uint64(caller) + 0x20},
		{0x18, returnAddress},
	})
	seed := map[string]uint64{"rip": framedRip, "rsp": framedRsp}

	trace := walker.StackTraceFromValues(seed, 8)

	checkFrames(t, ipSPSources(trace), []frameIPSPSource{
		{framedRip, framedRsp, SourceCurrent},
		{returnAddress, framedRbp + 0x18, SourceScan},
	})
}

// A function that called itself returns to its own call site: the unwind
// lists both frames and goes on to the outer caller, as the stack moved
// between them.
func TestARecursiveCallUnwindsThroughBothFrames(t *testing.T) {
	outerRbp := callerRbp - framedRbp
	walker := framePointerWalkerWith([][2]uint64{
		{8, framedRip},
		{outerRbp, 0},
		{outerRbp + 8, returnAddress},
	})
	seed := map[string]uint64{"rip": framedRip, "rsp": framedRsp, "rbp": framedRbp}

	trace := walker.StackTraceFromValues(seed, 3)

	checkFrames(t, ipSPSources(trace), []frameIPSPSource{
		{framedRip, framedRsp, SourceCurrent},
		{framedRip, framedRbp + 16, SourceUnwind},
		{returnAddress, callerRbp + 16, SourceUnwind},
	})
}

// On a root none of NT's (the Windows hypervisor's), only its own image
// holds return addresses: an NT module's address on its stack is a guest's
// value, which the scan does not take for a frame.
func TestAForeignRootScanTakesOnlyItsOwnImage(t *testing.T) {
	// The fixture image twice: the hypervisor's at image, and an NT
	// module's copy after the stack. The stack holds a return address into
	// each, the NT one nearer its top.
	const ntImage = stack + 0x2000
	ntReturnAddress := ntImage + uint64(caller) + 0x10
	memory := framePointerImage()
	memory = append(memory, make([]byte, 0x2000)...)
	memory = append(memory, framePointerImage()...)
	at := func(address uint64) int { return int(address - image) }
	for _, slot := range [][2]uint64{{0, callerRbp}, {8, ntReturnAddress}, {0x18, returnAddress}} {
		put(memory, at(framedRbp)+int(slot[0]), le64(slot[1]))
	}
	walker := &Walker{
		Arch:    arch.Amd64,
		Memory:  flatMemory{image, memory},
		Modules: []guest.ModuleInfo{guest.NewModuleInfo("fixture.sys", base.VirtAddr(ntImage), imageSize)},
		Foreign: &ForeignImage{Module: guest.NewModuleInfo("hv", base.VirtAddr(image), imageSize)},
	}

	walk := walker.StackTraceSeeded(archunwind.NewFrameRegisters(base.CodeMachineAmd64, framedRip, framedRsp),
		SourceSeed, 8, nil)

	var frames []uint64
	for _, frame := range walk.Frames {
		frames = append(frames, frame.Frame.IP)
	}
	checkFrames(t, frames, []uint64{framedRip, returnAddress})
}

// Windows hypervisor code whose unwind data leaves out its prolog's sub
// rsp, 0x28, as some assembly's does from build 22621 (its
// external-interrupt exit handler's): at its call, the data's frame would
// read the return address from the spill area, where a stale one lies. The
// walk takes the prolog's frame, which keeps the caller's RSP aligned as at
// every call, and reaches the real caller.
func TestAHypervisorFrameWhoseUnwindDataMisalignsItsCallerTakesItsProlog(t *testing.T) {
	// The handler, the code that calls it, what it calls, and another call
	// site whose return address is the stale one. Each calls with the 5
	// bytes before its offset 0x10.
	const (
		handler uint32 = 0x1100
		entry   uint32 = 0x1200
		callee  uint32 = 0x1300
		decoy   uint32 = 0x1400
	)
	returnsTo := func(function uint32) uint64 { return image + uint64(function) + 0x10 }
	// The handler's RSP at its call, 16-byte aligned as at every call.
	rsp := stack + 0x800

	memory := framePointerImage()
	// Four RUNTIME_FUNCTIONs, all with the fixture's unwind data of no
	// codes at 0x2110.
	put(memory, 0x124, le32(48))
	for index, begin := range []uint32{handler, entry, callee, decoy} {
		at := 0x2000 + 12*index
		put(memory, at, le32(begin))
		put(memory, at+4, le32(begin+0x80))
		put(memory, at+8, le32(0x2110))
	}
	for _, call := range [][2]uint32{{handler, callee}, {entry, handler}, {decoy, callee}} {
		at := int(call[0])
		for i := at; i < at+0xb; i++ {
			memory[i] = 0x90
		}
		memory[at+0xb] = 0xe8
		put(memory, at+0xc, le32(call[1]-(call[0]+0x10)))
	}
	put(memory, int(handler), []byte{0x48, 0x83, 0xec, 0x28})
	memory = append(memory, make([]byte, 0x2000)...)
	for _, slot := range [][2]uint64{
		{rsp - 8, returnsTo(handler)},
		{rsp, returnsTo(decoy)},
		{rsp + 0x28, returnsTo(entry)},
	} {
		put(memory, int(slot[0]-image), le64(slot[1]))
	}
	hv := guest.NewModuleInfo("hv", base.VirtAddr(image), imageSize)
	walker := &Walker{
		Arch:    arch.Amd64,
		Memory:  flatMemory{image, memory},
		Modules: []guest.ModuleInfo{hv},
		Foreign: &ForeignImage{Module: hv, FunctionStarts: []uint32{handler, entry, callee, decoy}},
	}

	walk := walker.StackTraceSeeded(
		archunwind.NewFrameRegisters(base.CodeMachineAmd64, image+uint64(callee), rsp-8), SourceSeed, 8, nil)

	checkFrames(t, ipSources(walk), []frameIPSource{
		{image + uint64(callee), SourceSeed},
		{returnsTo(handler), SourceUnwind},
		{returnsTo(entry), SourceProlog},
	})
}

// An unwind that lands on a value no code can sit at (the null page, a
// non-canonical address) went wrong: it is not listed as a frame, and the
// caller is found by scanning above it.
func TestAReturnAddressInTheNullPageIsNotAFrame(t *testing.T) {
	walker := framePointerWalkerWith([][2]uint64{{8, 0x288}, {0x18, returnAddress}})
	seed := map[string]uint64{"rip": framedRip, "rsp": framedRsp, "rbp": framedRbp}

	trace := walker.StackTraceFromValues(seed, 8)

	checkFrames(t, ipSources(trace), []frameIPSource{
		{framedRip, SourceCurrent},
		{returnAddress, SourceScan},
	})
}

// A context's missing registers stay unknown rather than reading zero.
// (Ported from saved_register_context_preserves_missing_values onto
// FrameRegistersFromLookup; the saved-thread-registers half is not ported.)
func TestSavedRegisterContextPreservesMissingValues(t *testing.T) {
	values := map[string]uint64{"rip": 0xffff_f800_1000, "rsp": 0xffff_a000_2000, "rbp": 0xffff_a000_2100}
	context := FrameRegistersFromLookup(arch.Amd64, lookupIn(arch.Amd64, values))
	if context.PC != 0xffff_f800_1000 || context.SP != 0xffff_a000_2000 {
		t.Errorf("(pc, sp) = (%#x, %#x)", context.PC, context.SP)
	}
	if rbp, ok := context.Get(5); !ok || rbp != 0xffff_a000_2100 {
		t.Errorf("rbp = %#x, %v", rbp, ok)
	}
	if rbx, ok := context.Get(3); ok {
		t.Errorf("rbx = %#x, want unknown", rbx)
	}
}

// Go additions below: the dump-facing entry points.

// A raw CONTEXT record walks as its registers do, and each frame names its
// module, RVA and a label.
func TestARawContextWalksAndFramesNameTheirModule(t *testing.T) {
	walker := framePointerWalker()
	context := make([]byte, arch.Amd64.ContextSize())
	flags := arch.Amd64.ContextFlags()
	binary.LittleEndian.PutUint32(context[flags.Offset:], flags.Control|flags.Integer)
	registerMap := arch.Amd64.RegisterMap()
	for name, value := range map[string]uint64{"rip": framedRip, "rsp": framedRsp, "rbp": framedRbp} {
		if err := registerMap.WriteU64(name, context, value); err != nil {
			t.Fatal(err)
		}
	}

	trace := walker.StackTraceFromContext(context, 8).StackTrace()

	if len(trace.Frames) != 2 {
		t.Fatalf("frames = %+v", trace.Frames)
	}
	frame := trace.Frames[1]
	if frame.IP != returnAddress || frame.Source != SourceUnwind || !frame.AfterCall {
		t.Errorf("frame 1 = %+v", frame)
	}
	if frame.ModuleIndex == nil || *frame.ModuleIndex != 0 || frame.Module == nil || *frame.Module != "fixture.sys" ||
		frame.RVA == nil || *frame.RVA != caller+0x10 {
		t.Errorf("frame 1 module = %v %v %v", frame.ModuleIndex, frame.Module, frame.RVA)
	}
	if frame.Label != "fixture+0x1210" {
		t.Errorf("frame 1 label = %q", frame.Label)
	}
	if label := walker.Label(0x1234); label != "0x1234" {
		t.Errorf("label outside every module = %q", label)
	}
	encoded, err := json.Marshal(trace.Frames[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"source":"current"`) || !strings.Contains(string(encoded), `"module_index":0`) {
		t.Errorf("JSON = %s", encoded)
	}
}

// FunctionRange and FunctionEntry read the module's .pdata; code no module
// holds is found in the dynamic function tables.
func TestFunctionRangeAndEntry(t *testing.T) {
	walker := framePointerWalker()
	begin, end, ok := walker.FunctionRange(framedRip)
	if !ok || begin != image+uint64(framed) || end != image+uint64(framed)+0x80 {
		t.Errorf("FunctionRange = %#x, %#x, %v", begin, end, ok)
	}
	if _, _, ok := walker.FunctionRange(image + 0x1500); ok {
		t.Error("no entry covers 0x1500")
	}
	entry, err := walker.FunctionEntry(framedRip)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Module != "fixture" || len(entry.Entries) != 1 || entry.Incomplete != nil {
		t.Fatalf("entry = %+v", entry)
	}
	if body, ok := walker.FunctionBody(framedRip); !ok || body != image+uint64(framed)+4 {
		t.Errorf("FunctionBody = %#x, %v", body, ok)
	}

	walker.Dynamic = dynamicTable{}
	begin, end, ok = walker.FunctionRange(0x7000_1010)
	if !ok || begin != 0x7000_1000 || end != 0x7000_1040 {
		t.Errorf("dynamic FunctionRange = %#x, %#x, %v", begin, end, ok)
	}
}

type dynamicTable struct{}

func (dynamicTable) DynamicFunction(address uint64) (uint64, userdump.DynamicFunction, bool) {
	if address >= 0x7000_1000 && address < 0x7000_1040 {
		return 0x7000_0000, userdump.DynamicFunction{Begin: 0x1000, End: 0x1040, UnwindData: 0x2000}, true
	}
	return 0, userdump.DynamicFunction{}, false
}

// A frame in code an export precedes is labeled module!Export+offset, and
// the export's own address module!Export.
func TestALabelNamesTheExportBeforeIt(t *testing.T) {
	walker := framePointerWalker()
	memory := walker.Memory.(flatMemory).bytes
	// Data directory 0: an IMAGE_EXPORT_DIRECTORY at 0x2200 exporting
	// Framed (framed) by name and caller by ordinal only.
	const directory = 0x2200
	put(memory, 0x80+24+112, le32(directory))
	put(memory, 0x80+24+112+4, le32(0x100))
	put(memory, directory+12, le32(0x2280)) // Name
	put(memory, directory+16, le32(1))      // Base
	put(memory, directory+20, le32(2))      // NumberOfFunctions
	put(memory, directory+24, le32(1))      // NumberOfNames
	put(memory, directory+28, le32(0x2240)) // AddressOfFunctions
	put(memory, directory+32, le32(0x2250)) // AddressOfNames
	put(memory, directory+36, le32(0x2260)) // AddressOfNameOrdinals
	put(memory, 0x2240, le32(framed))
	put(memory, 0x2244, le32(caller))
	put(memory, 0x2250, le32(0x2290))
	put(memory, 0x2260, le16(0))
	put(memory, 0x2280, []byte("fixture.sys\x00"))
	put(memory, 0x2290, []byte("Framed\x00"))

	for _, c := range []struct {
		address uint64
		want    string
	}{
		{framedRip, "fixture!Framed+0x10"},
		{image + uint64(framed), "fixture!Framed"},
		{returnAddress, "fixture!Ordinal2+0x10"},
		{image + 0x1050, "fixture+0x1050"},
		{image + 0x2300, "fixture+0x2300"},
	} {
		if got := walker.Label(c.address); got != c.want {
			t.Errorf("Label(%#x) = %q, want %q", c.address, got, c.want)
		}
	}
}

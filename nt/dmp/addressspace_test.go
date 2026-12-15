package dmp

import (
	"errors"
	"testing"
	"unsafe"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
)

// The walk tests of ntoseye's src/base/memory.rs that cover what
// addressspace.go ports (writes, range walks, the translation cache, the
// memory-compression store and section views are not ported).

type fakePhysMem struct {
	data []byte
}

func (m *fakePhysMem) ReadPhysical(addr base.PhysAddr, buf []byte) error {
	start := uint64(addr)
	end := start + uint64(len(buf))
	if end < start || end > uint64(len(m.data)) {
		return base.BadPhysicalAddress(uint64(addr))
	}
	copy(buf, m.data[start:end])
	return nil
}

func (m *fakePhysMem) put(at, value uint64) { base.WriteU64(m.data, int(at), value) }

func pml4Index(va uint64) uint64 { return (va >> 39) & 0x1ff }
func pdptIndex(va uint64) uint64 { return (va >> 30) & 0x1ff }
func pdIndex(va uint64) uint64   { return (va >> 21) & 0x1ff }
func ptIndex(va uint64) uint64   { return (va >> 12) & 0x1ff }

// amd64Space is AMD64 page tables mapping one VA, with leaf as the final
// PTE.
func amd64Space(leaf uint64) (*fakePhysMem, uint64) {
	const va = 0x1_0000
	mem := &fakePhysMem{data: make([]byte, 0x7000)}
	mem.put(0x1000+pml4Index(va)*8, 0x2000|0b111)
	mem.put(0x2000+pdptIndex(va)*8, 0x3000|0b111)
	mem.put(0x3000+pdIndex(va)*8, 0x4000|0b111)
	mem.put(0x4000+ptIndex(va)*8, leaf)
	mem.put(0x5000, 0x1122_3344_5566_7788)
	return mem, va
}

func readU64(t *testing.T, s *AddressSpace, va uint64) (uint64, error) {
	t.Helper()
	var buf [8]byte
	err := s.ReadVirtual(base.VirtAddr(va), buf[:])
	return base.ReadU64(buf[:], 0), err
}

// A trimmed page keeps its frame on the standby list with the valid bit
// clear. Refusing to read it would report memory as gone that the target
// can still show. (The write half of ntoseye's test is not ported: a dump
// is read-only.)
func TestTransitionPteReadsTheFrameItStillOwns(t *testing.T) {
	// PFN 0x5, valid clear, transition (bit 11) set.
	mem, va := amd64Space(0x5000 | 1<<11)
	space := NewAmd64AddressSpace(mem, 0x1000)

	value, err := readU64(t, space, va)
	if err != nil || value != 0x1122_3344_5566_7788 {
		t.Errorf("read = %#x %v", value, err)
	}
	translation, ok, err := space.VirtToPhys(base.VirtAddr(va))
	if err != nil || !ok || translation.Residency != Transition {
		t.Errorf("translation = %+v %v %v", translation, ok, err)
	}
}

// Windows' L1TF mitigation sets a high bit (InvalidPteMask) in a
// non-present PTE's frame, recording that with SwizzleBit (bit 4) clear. A
// trimmed kernel stack's transition PTE read as-is points past RAM; its
// frame is the one with the mask cleared.
func TestASwizzledTransitionPteReadsItsRealFrame(t *testing.T) {
	const mask = 1 << 45
	read := func(leaf uint64) (uint64, error) {
		mem, va := amd64Space(leaf)
		space := NewAmd64AddressSpace(mem, 0x1000)
		space.InvalidPteMask = mask
		return readU64(t, space, va)
	}
	if value, err := read(0x5000 | mask | 1<<11); err != nil || value != 0x1122_3344_5566_7788 {
		t.Errorf("swizzled = %#x %v", value, err)
	}
	// With SwizzleBit set the entry was stored as-is: the bit is its own.
	if _, err := read(0x5000 | mask | 1<<11 | 1<<4); err == nil {
		t.Error("an unswizzled entry's high bit was cleared")
	}
}

// The other invalid forms store a prototype-PTE pointer or a page-file
// offset where a transition PTE stores a frame. Reading those bits as a
// frame would hand back unrelated physical memory as if it were the
// caller's page.
func TestPrototypeAndPagefilePtesAreNotReadAsFrames(t *testing.T) {
	for _, c := range []struct {
		name string
		leaf uint64
	}{{"prototype", 0x5000 | 1<<11 | 1<<10}, {"page file", 0x5000}} {
		mem, va := amd64Space(c.leaf)
		if _, err := readU64(t, NewAmd64AddressSpace(mem, 0x1000), va); err == nil {
			t.Errorf("%s PTE was followed as if its bits were a page frame", c.name)
		}
	}
}

// A large-page entry's bit 12 is PAT, not address. Read as a frame bit,
// every PAT-typed large mapping resolves one page off.
func TestLargePageWalkIgnoresPatBit(t *testing.T) {
	const pat = 1 << 12
	mem, _ := amd64Space(0)
	const va = 0x0020_0000 + 0x1008
	mem.put(0x3000+pdIndex(va)*8, 0x0040_0000|pat|0x80|0b111)
	mem.data = append(mem.data, make([]byte, 0x0060_0000-len(mem.data))...)
	mem.put(0x0040_1008, 0xfeed_face)
	mem.put(0x0040_2008, 0xbad_f00d)

	value, err := readU64(t, NewAmd64AddressSpace(mem, 0x1000), va)
	if err != nil || value != 0xfeed_face {
		t.Errorf("read = %#x %v", value, err)
	}
}

func TestIdentityDtbSkipsPageTableWalk(t *testing.T) {
	mem := &fakePhysMem{data: make([]byte, 0x2000)}
	mem.put(0x1000, 0xDEADBEEFCAFEBABE)
	space := NewAmd64AddressSpace(mem, DTBIdentity)

	value, err := readU64(t, space, 0x1000)
	if err != nil || value != 0xDEADBEEFCAFEBABE {
		t.Errorf("read = %#x %v", value, err)
	}
}

func TestIdentityDtbCrossBoundaryRead(t *testing.T) {
	mem := &fakePhysMem{data: make([]byte, 0x3000)}
	for i := 0xFF0; i < 0x1010; i++ {
		mem.data[i] = byte(i & 0xFF)
	}
	space := NewAmd64AddressSpace(mem, DTBIdentity)

	buf := make([]byte, 0x20)
	if err := space.ReadVirtual(0xFF0, buf); err != nil {
		t.Fatal(err)
	}
	if buf[0] != 0xF0 || buf[0x10] != 0x00 || buf[0x1F] != 0x0F {
		t.Errorf("buf = %x", buf)
	}
}

func TestArm64KernelWalkUsesUpperHalfOfCombinedRootPage(t *testing.T) {
	mem := &fakePhysMem{data: make([]byte, 0x6000)}
	const kernelVA = 0xffff_8000_0000_0000
	const rootPage = 0x1000
	mem.put(rootPage+pml4Index(kernelVA)*8, 0x2000|0b11)
	mem.put(0x2000, 0x3000|0b11)
	mem.put(0x3000, 0x4000|0b11)
	mem.put(0x4000, 0x5000|0b11)
	mem.put(0x5000, 0xDEAD_BEEF_CAFE_BABE)
	space := NewArm64AddressSpace(mem, rootPage, rootPage)

	value, err := readU64(t, space, kernelVA)
	if err != nil || value != 0xDEAD_BEEF_CAFE_BABE {
		t.Errorf("read = %#x %v", value, err)
	}
}

// ARM64 Windows trims a page as AMD64 Windows does, into an
// _MMPTE_TRANSITION with the same bit layout; a swapped-out kernel stack is
// read through one.
func TestArm64TransitionPteReadsTheFrameItStillOwns(t *testing.T) {
	read := func(leaf uint64) (uint64, bool) {
		mem := &fakePhysMem{data: make([]byte, 0x7000)}
		mem.put(0x1000, 0x2000|0b11)
		mem.put(0x2000, 0x3000|0b11)
		mem.put(0x3000, 0x4000|0b11)
		mem.put(0x4000, leaf)
		mem.put(0x6000, 0x1122_3344_5566_7788)
		value, err := readU64(t, NewArm64AddressSpace(mem, 0x1000, 0x1000), 0)
		return value, err == nil
	}
	if value, ok := read(0x6000 | 1<<11); !ok || value != 0x1122_3344_5566_7788 {
		t.Errorf("transition = %#x %v", value, ok)
	}
	// A prototype or page-file entry holds no frame.
	if _, ok := read(0x6000 | 1<<11 | 1<<10); ok {
		t.Error("prototype PTE read")
	}
	if _, ok := read(0x6000); ok {
		t.Error("page-file PTE read")
	}
}

// AP[1] (bit 6) opens a page to EL0 and AP[2] (bit 7) makes it read-only;
// the execute-never bit that applies is UXN for a user address and PXN for
// a kernel one. A Windows user page's level-0 entry has APTable[0] set,
// which with hierarchical permissions on would forbid EL0 access, so table
// bits must not restrict (Windows sets TCR_EL1.HPD).
func TestArm64PermissionsComeFromTheMappingDescriptor(t *testing.T) {
	read := func(leaf, va uint64) Translation {
		mem := &fakePhysMem{data: make([]byte, 0x7000)}
		// A user page's real level-0 entry: APTable[0] (bit 61) and
		// NSTable set.
		mem.put(0x1000+pml4Index(va)*8, 0x2000|0xa0e0<<48|0b11)
		mem.put(0x2000+pdptIndex(va)*8, 0x3000|0b11)
		mem.put(0x3000+pdIndex(va)*8, 0x4000|0b11)
		mem.put(0x4000+ptIndex(va)*8, leaf|0x6000|0b11)
		translation, ok, err := NewArm64AddressSpace(mem, 0x1000, 0x1000).VirtToPhys(base.VirtAddr(va))
		if err != nil || !ok {
			t.Fatalf("%#x: %v %v", va, ok, err)
		}
		return translation
	}
	const (
		user     = 1 << 6
		readOnly = 1 << 7
		pxn      = 1 << 53
		uxn      = 1 << 54
	)

	// A thread's TEB: user, never executed.
	teb := read(user|uxn|pxn, 0x26f_4000)
	if teb.Address != 0x6000 || !teb.User || !teb.NX {
		t.Errorf("teb = %+v", teb)
	}
	// User code: user, executable at EL0.
	code := read(user|readOnly|pxn, 0x7762_0000)
	if !code.User || code.NX {
		t.Errorf("code = %+v", code)
	}
	// Kernel code: EL1 only, executable at EL1.
	kernel := read(readOnly|uxn, 0xffff_f803_3f0e_b000)
	if kernel.User || kernel.NX || !kernel.UXN {
		t.Errorf("kernel = %+v", kernel)
	}
}

// Not a port: a synthesized complete memory dump opened from bytes serves
// its header, its physical pages, and kernel virtual memory through the
// page tables it holds.
func TestOpenBytesServesHeaderPhysicalAndVirtualMemory(t *testing.T) {
	// Pages 1..6 hold the tables of amd64Space (root at 0x1000) and its
	// data page; page 0 is not in the dump.
	tables, va := amd64Space(0x5000 | 0b111)
	// The second, empty range makes the page data start (FirstPageOffset)
	// past the first range; the walk stops at the declared total before it.
	data := completeDump([][2]uint64{{1, 6}, {0, 0}}, 6, 6)
	pageData := len(data) - 6*pageSize
	copy(data[pageData:], tables.data[0x1000:0x7000])
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.MachineImageType)), uint32(arch.IMAGE_FILE_MACHINE_AMD64))
	base.WriteU64(data, int(unsafe.Offsetof(Header64{}.DirectoryTableBase)), 0x1000)
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.BugCheckCode)), 0x50)
	base.WriteU32(data, int(unsafe.Offsetof(Header64{}.NumberProcessors)), 2)

	mem, err := OpenBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	info := mem.Info()
	if info.BugCheckCode != 0x50 || info.NumberProcessors != 2 || info.IsTriage || mem.Arch() != arch.Amd64 {
		t.Errorf("info = %+v", info)
	}
	if len(mem.PhysicalPages()) != 6 {
		t.Errorf("pages = %+v", mem.PhysicalPages())
	}
	var buf [8]byte
	if err := mem.ReadPhysical(0x5000, buf[:]); err != nil || base.ReadU64(buf[:], 0) != 0x1122_3344_5566_7788 {
		t.Errorf("physical read = %x %v", buf, err)
	}
	if err := mem.ReadPhysical(0x0, buf[:]); !errors.Is(err, base.ErrBadPhysicalAddress) {
		t.Errorf("page 0: %v", err)
	}
	if value, err := readU64(t, mem.KernelAddressSpace(), va); err != nil || value != 0x1122_3344_5566_7788 {
		t.Errorf("virtual read = %#x %v", value, err)
	}
	if err := mem.ReadVirtual(0x7fff_0000, buf[:]); !errors.Is(err, base.ErrBadVirtualAddress) {
		t.Errorf("unmapped read: %v", err)
	}
}

// Not a port: a triage dump's virtual memory is the regions it captured.
func TestOpenBytesTriageReadsCapturedVirtualMemory(t *testing.T) {
	content := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	dump := makeTriageDump([]TriageBlock{{Address: 0xfffff800_00001000, Size: 0x100}},
		[]memRegion{{0xfffff800_00001000, content}})
	mem, err := OpenBytes(dump)
	if err != nil {
		t.Fatal(err)
	}
	if !mem.IsTriage() || !mem.Info().IsTriage {
		t.Error("not a triage dump")
	}
	var buf [8]byte
	if err := mem.ReadVirtual(0xfffff800_00001000, buf[:]); err != nil || string(buf[:]) != string(content) {
		t.Errorf("read = %x %v", buf, err)
	}
	if err := mem.ReadVirtual(0xfffff800_00002000, buf[:]); !errors.Is(err, base.ErrAddressNotInDump) {
		t.Errorf("uncaptured read: %v", err)
	}
}

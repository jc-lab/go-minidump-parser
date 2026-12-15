package arm64

import "testing"

// Windows keeps a writable page read-only to the hardware (NotDirty, AP[2])
// until its first write, and marks it writable in software bit 55: such a
// page is writable and clean, not read-only.
func TestFlagsFollowWindowsWritableAndDirtyBits(t *testing.T) {
	const user = 0x0000_0219_8000_0000
	flags := func(entry uint64) string {
		return EntryAttributes(entry, Pte, user).Flags
	}
	// A private page of a 22631 process after its working set was trimmed
	// and the page read back: Writable, NotDirty, UXN, PXN.
	const clean uint64 = 0x00E0_0001_50E3_7FC3
	if got := flags(clean); got != "----A--UW-V" {
		t.Errorf("clean = %q", got)
	}
	if got := flags(clean &^ (1 << 7)); got != "---DA--UW-V" {
		t.Errorf("written = %q", got)
	}
	// Image code: neither Writable nor written, executable at EL0.
	code := clean &^ (1 << 55) &^ (1 << 54)
	if got := flags(code); got != "----A--UREV" {
		t.Errorf("code = %q", got)
	}
	if got := flags(code | 1<<56); got != "C---A--UREV" {
		t.Errorf("copy-on-write = %q", got)
	}
}

// A block descriptor's bits below the block size are nT (bit 16) or RES0,
// not output address.
func TestBlockFramesIgnoreNonAddressBits(t *testing.T) {
	const nT = 1 << 16
	if got := DecodeEntry(Ppe, 0x4000_0000|nT|0b01); got != (TableEntry{Kind: Leaf, Frame: 0x4000_0000}) {
		t.Errorf("L1 block decodes to %+v", got)
	}
	if got := DecodeEntry(Pde, 0x0060_0000|nT|0b01); got != (TableEntry{Kind: Leaf, Frame: 0x0060_0000}) {
		t.Errorf("L2 block decodes to %+v", got)
	}
}

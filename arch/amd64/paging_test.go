package amd64

import "testing"

// In a large-page entry bit 12 is PAT, not address: reading it as one
// resolves every PAT-typed large mapping one page off.
func TestLargePageFramesIgnoreThePatBit(t *testing.T) {
	const pat = 1 << 12
	pdpte := uint64(0x4000_0000 | pat | 0x80 | 0b111)
	if got := DecodeEntry(Ppe, pdpte); got != (TableEntry{Kind: Leaf, Frame: 0x4000_0000}) {
		t.Errorf("PDPTE decodes to %+v", got)
	}
	pde := uint64(0x0040_0000 | pat | 0x80 | 0b111)
	if got := DecodeEntry(Pde, pde); got != (TableEntry{Kind: Leaf, Frame: 0x0040_0000}) {
		t.Errorf("PDE decodes to %+v", got)
	}
}

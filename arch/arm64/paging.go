package arm64

// AArch64 stage-1 paging, 4 KiB granule: what each descriptor's bits mean.
// Ported from ntoseye's src/arch/arm64/paging.rs (the Paging impl), with
// the architecture-neutral types it uses from src/arch/paging.rs and
// src/base/types.rs (PageTableLevel, TableEntry, MappingPermissions,
// PteAttributes), which this module's base and arch packages do not have:
// arch/amd64 keeps its own copy of them.
//
// bits[1:0]: 0b00 invalid, 0b01 block (L0-L2), 0b11 table (L0-L2) / page
// (L3). Block and page descriptors carry AP[2:1], PXN, and UXN. Windows
// disables hierarchical permissions (TCR_EL1.HPD), so a table descriptor's
// APTable/PXNTable/UXNTable bits restrict nothing. Output address bits
// [47:12] support a 48-bit PA space.

// PageTableLevel is a page-table level, by WinDbg's name for its entries:
// PXE, PPE, PDE, or PTE (AArch64 levels 0 to 3).
type PageTableLevel int

const (
	Pxe PageTableLevel = iota
	Ppe
	Pde
	Pte
)

// Levels is every level a walk reads, root first. Each is a table of 512
// eight-byte entries indexed by the address bits from Shift.
var Levels = [...]PageTableLevel{Pxe, Ppe, Pde, Pte}

// Shift is the lowest address bit the level's entries' index takes: each
// entry spans 1 << Shift bytes.
func (l PageTableLevel) Shift() uint {
	switch l {
	case Pxe:
		return 39
	case Ppe:
		return 30
	case Pde:
		return 21
	}
	return 12
}

// Label is WinDbg's name for the level's entries.
func (l PageTableLevel) Label() string {
	return [...]string{"PXE", "PPE", "PDE", "PTE"}[l]
}

func (l PageTableLevel) String() string { return l.Label() }

// TableEntryKind is what a page-table entry means at its level.
type TableEntryKind int

const (
	// Absent: it maps nothing.
	Absent TableEntryKind = iota
	// Table: it points at the next level's table.
	Table
	// Leaf: it maps the page or block starting at Frame.
	Leaf
)

// TableEntry is a decoded entry: its kind and, for Table and Leaf, the
// frame it points at.
type TableEntry struct {
	Kind  TableEntryKind
	Frame uint64
}

// MappingPermissions is the access a mapping grants.
type MappingPermissions struct {
	User bool
	// NX is execute-never for the address's half: PXN in the kernel half
	// and UXN in the user half.
	NX bool
	// UXN is the descriptor's UXN.
	UXN bool
}

// PteMarks are the bits of an entry WinDbg's !pte flag string shows beyond
// those PteAttributes carries.
type PteMarks struct {
	CopyOnWrite  bool
	Global       bool
	Dirty        bool
	Accessed     bool
	CacheDisable bool
	WriteThrough bool
}

// PteAttributes is a page-table entry decoded at its level. For an entry
// pointing at a lower table, Writable, User and NX are the restrictions it
// places on what lies below.
type PteAttributes struct {
	Present bool `json:"present"`
	// LargePage is whether the entry maps a large page instead of pointing
	// to a lower table.
	LargePage bool `json:"large_page"`
	Writable  bool `json:"writable"`
	User      bool `json:"user"`
	NX        bool `json:"nx"`
	// PFN is the frame the entry points at.
	PFN uint64 `json:"pfn"`
	// Flags is WinDbg's flag string for the entry.
	Flags string `json:"flags"`
}

// NewPteAttributes is the attributes with WinDbg's flag string
// (CGLDANTUWEV, - for each clear bit, K/R for kernel and read-only).
func NewPteAttributes(present, largePage, writable, user, nx bool, pfn uint64, marks PteMarks) PteAttributes {
	flag := func(set bool, letter byte) byte {
		if set {
			return letter
		}
		return '-'
	}
	choose := func(set bool, yes, no byte) byte {
		if set {
			return yes
		}
		return no
	}
	flags := []byte{
		flag(marks.CopyOnWrite, 'C'),
		flag(marks.Global, 'G'),
		flag(largePage, 'L'),
		flag(marks.Dirty, 'D'),
		flag(marks.Accessed, 'A'),
		flag(marks.CacheDisable, 'N'),
		flag(marks.WriteThrough, 'T'),
		choose(user, 'U', 'K'),
		choose(writable, 'W', 'R'),
		flag(!nx, 'E'),
		flag(present, 'V'),
	}
	return PteAttributes{
		Present:   present,
		LargePage: largePage,
		Writable:  writable,
		User:      user,
		NX:        nx,
		PFN:       pfn,
		Flags:     string(flags),
	}
}

// Descriptor is an AArch64 translation-table descriptor, read by its
// hardware bits.
type Descriptor uint64

// IsValid: 0b01 a block, 0b11 a table or page; 0b00 invalid, 0b10
// reserved.
func (d Descriptor) IsValid() bool { return d&0b01 != 0 }

func (d Descriptor) IsBlock() bool { return d&0b11 == 0b01 }

// IsTableOrPage is 0b11: a table descriptor above the last level, a page
// descriptor at it.
func (d Descriptor) IsTableOrPage() bool { return d&0b11 == 0b11 }

// Frame is output address bits [47:12] (48-bit PA space), kept in place.
func (d Descriptor) Frame() uint64 { return uint64(d) & 0x0000_FFFF_FFFF_F000 }

// HugeFrame is the output address of an L1 (1 GiB) block descriptor. The
// bits below the block size are not address: bit 16 is nT, the rest are
// RES0.
func (d Descriptor) HugeFrame() uint64 { return d.Frame() &^ (1<<Ppe.Shift() - 1) }

// LargeFrame is the output address of an L2 (2 MiB) block descriptor (see
// HugeFrame).
func (d Descriptor) LargeFrame() uint64 { return d.Frame() &^ (1<<Pde.Shift() - 1) }

// IsUser is AP[1] (bit 6): EL0 may access the mapping.
func (d Descriptor) IsUser() bool { return d&(1<<6) != 0 }

// IsWritable reports whether the page may be written: Windows' Writable
// (bit 55, a software bit), or a mapping the hardware already lets be
// written. Windows keeps a writable page read-only to the hardware until
// its first write faults, so AP[2] alone calls a clean writable page
// read-only.
func (d Descriptor) IsWritable() bool { return d&(1<<55) != 0 || d.IsDirty() }

// IsDirty is AP[2] (bit 7, Windows' NotDirty) clear: the hardware lets the
// mapping be written, which Windows allows once it has been.
func (d Descriptor) IsDirty() bool { return d&(1<<7) == 0 }

// IsCopyOnWrite is Windows' CopyOnWrite (bit 56): a write gets a private
// copy.
func (d Descriptor) IsCopyOnWrite() bool { return d&(1<<56) != 0 }

// IsPXN is privileged execute-never (PXN, bit 53) on a block/page
// descriptor.
func (d Descriptor) IsPXN() bool { return d&(1<<53) != 0 }

// IsUXN is unprivileged execute-never (UXN, bit 54) on a block/page
// descriptor.
func (d Descriptor) IsUXN() bool { return d&(1<<54) != 0 }

// IsKernelAddress reports bit 55, which selects TTBR1.
func IsKernelAddress(va uint64) bool { return va&(1<<55) != 0 }

// CanonicalHalves is the 48-bit TTBR0 and TTBR1 ranges.
func CanonicalHalves() (uint64, uint64) {
	return 0x0001_0000_0000_0000, 0xffff_0000_0000_0000
}

// CouldBePointer accepts any value: a return address a
// pointer-authenticated prolog saved carries its authentication code in
// the upper bits.
func CouldBePointer(uint64) bool { return true }

// SystemRangeStart is the canonical upper half, as on every 64-bit Windows.
func SystemRangeStart() uint64 { return 0xffff_8000_0000_0000 }

// SeparateKernelRoot is true: kernel addresses translate through TTBR1.
func SeparateKernelRoot() bool { return true }

// DecodeEntry is what entry means at level. At the last level an entry
// maps a page or nothing.
func DecodeEntry(level PageTableLevel, entry uint64) TableEntry {
	d := Descriptor(entry)
	switch {
	case !d.IsValid():
		return TableEntry{Kind: Absent}
	// Windows maps no 512 GiB level-0 blocks.
	case level == Pxe && d.IsBlock():
		return TableEntry{Kind: Absent}
	case level == Ppe && d.IsBlock():
		return TableEntry{Kind: Leaf, Frame: d.HugeFrame()}
	case level == Pde && d.IsBlock():
		return TableEntry{Kind: Leaf, Frame: d.LargeFrame()}
	// At the last level 0b01 is reserved.
	case level == Pte && !d.IsTableOrPage():
		return TableEntry{Kind: Absent}
	case level == Pte:
		return TableEntry{Kind: Leaf, Frame: d.Frame()}
	}
	return TableEntry{Kind: Table, Frame: d.Frame()}
}

// MappingPermissionsOf is the mapping descriptor's own permissions:
// Windows sets TCR_EL1.HPD, so the table descriptors above keep their own
// bits in APTable/PXNTable/UXNTable (a user page's level-0 entry has
// APTable[0] set) and restrict nothing.
func MappingPermissionsOf(path []uint64, va uint64) MappingPermissions {
	var leaf Descriptor
	if len(path) > 0 {
		leaf = Descriptor(path[len(path)-1])
	}
	nx := leaf.IsUXN()
	if IsKernelAddress(va) {
		nx = leaf.IsPXN()
	}
	return MappingPermissions{User: leaf.IsUser(), NX: nx, UXN: leaf.IsUXN()}
}

// EntryAttributes is entry decoded at level for !pte, on the walk of
// address.
func EntryAttributes(entry uint64, level PageTableLevel, address uint64) PteAttributes {
	d := Descriptor(entry)
	bit := func(n uint) bool { return entry&(1<<n) != 0 }
	upperLevel := level == Ppe || level == Pde
	block := upperLevel && d.IsBlock()
	// A block or page descriptor maps; a table descriptor's permission bits
	// are Windows' own (it sets TCR_EL1.HPD), so it restricts nothing below
	// it.
	table := level != Pte && !block
	kernel := IsKernelAddress(address)
	var writable, user, nx bool
	if table {
		writable, user, nx = true, !kernel, false
	} else {
		writable, user = d.IsWritable(), d.IsUser()
		if kernel {
			nx = d.IsPXN()
		} else {
			nx = d.IsUXN()
		}
	}
	present := d.IsValid()
	if level == Pte {
		present = d.IsTableOrPage()
	}
	// A mapping is global with nG (bit 11) clear and accessed with AF (bit
	// 10) set. Table descriptors have none of these.
	var marks PteMarks
	if !table {
		marks = PteMarks{
			CopyOnWrite: d.IsCopyOnWrite(),
			Global:      !bit(11),
			Dirty:       d.IsDirty(),
			Accessed:    bit(10),
		}
	}
	return NewPteAttributes(present, block, writable, user, nx, d.Frame()>>12, marks)
}

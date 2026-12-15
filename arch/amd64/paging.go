package amd64

// AMD64 four-level paging: what each entry's hardware bits mean. Ported
// from ntoseye's src/arch/amd64/paging.rs (the Paging impl), with the
// architecture-neutral types it uses from src/arch/paging.rs and
// src/base/types.rs (PageTableLevel, TableEntry, MappingPermissions,
// PteAttributes), which this module's base and arch packages do not have:
// arch/arm64 keeps its own copy of them.

// PFN_MASK is the x64 page-table entry physical-address field: bits 51:12
// (MAXPHYADDR = 52).
const PFN_MASK uint64 = 0x000F_FFFF_FFFF_F000

// PageTableLevel is a page-table level, by WinDbg's name for its entries:
// PXE, PPE, PDE, or PTE.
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
	// NX is execute-never for the address's half.
	NX bool
	// UXN is AArch64's; never set on AMD64.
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

// Entry is an AMD64 page-table entry, read by its hardware bits.
type Entry uint64

func (e Entry) IsPresent() bool { return e&1 != 0 }

func (e Entry) IsWritable() bool { return e&0x2 != 0 }

func (e Entry) IsUser() bool { return e&0x4 != 0 }

// IsLarge is PS: a PDPTE or PDE maps a 1 GiB or 2 MiB page instead of
// pointing at a table. In a PTE bit 7 is PAT.
func (e Entry) IsLarge() bool { return e&0x80 != 0 }

func (e Entry) IsNX() bool { return e&(1<<63) != 0 }

// Frame is the table or 4 KiB page the entry points at.
func (e Entry) Frame() uint64 { return uint64(e) & PFN_MASK }

// HugeFrame is the base of the 1 GiB page a large PDPTE maps. In a
// large-page entry bit 12 is PAT and the bits below the page size are
// reserved, not address.
func (e Entry) HugeFrame() uint64 { return e.Frame() &^ (1<<Ppe.Shift() - 1) }

// LargeFrame is the base of the 2 MiB page a large PDE maps (see
// HugeFrame).
func (e Entry) LargeFrame() uint64 { return e.Frame() &^ (1<<Pde.Shift() - 1) }

// IsKernelAddress reports whether va lies in the canonical upper half.
func IsKernelAddress(va uint64) bool { return va >= 0xffff_8000_0000_0000 }

// CanonicalHalves is the end of the user half and the start of the kernel
// half of the canonical address space.
func CanonicalHalves() (uint64, uint64) {
	return 0x0000_8000_0000_0000, 0xffff_8000_0000_0000
}

// CouldBePointer reports whether value is canonical: bits 63:47 all equal.
func CouldBePointer(value uint64) bool {
	userEnd, kernelStart := CanonicalHalves()
	return value < userEnd || value >= kernelStart
}

// SystemRangeStart is the canonical upper half, as on every 64-bit Windows.
func SystemRangeStart() uint64 { return 0xffff_8000_0000_0000 }

// SeparateKernelRoot is false: one CR3 covers both halves.
func SeparateKernelRoot() bool { return false }

// DecodeEntry is what entry means at level. At the last level an entry
// maps a page or nothing.
func DecodeEntry(level PageTableLevel, entry uint64) TableEntry {
	e := Entry(entry)
	if !e.IsPresent() {
		return TableEntry{Kind: Absent}
	}
	switch {
	case level == Ppe && e.IsLarge():
		return TableEntry{Kind: Leaf, Frame: e.HugeFrame()}
	case level == Pde && e.IsLarge():
		return TableEntry{Kind: Leaf, Frame: e.LargeFrame()}
	case level == Pte:
		return TableEntry{Kind: Leaf, Frame: e.Frame()}
	}
	return TableEntry{Kind: Table, Frame: e.Frame()}
}

// MappingPermissionsOf is the access the mapping of va grants, from the
// entries its walk read, root first. Every level restricts what lies below
// it: a page is user-accessible only if each entry allows it, and
// no-execute if any entry says so.
func MappingPermissionsOf(path []uint64, _ uint64) MappingPermissions {
	user := true
	nx := false
	for _, entry := range path {
		user = user && Entry(entry).IsUser()
		nx = nx || Entry(entry).IsNX()
	}
	return MappingPermissions{User: user, NX: nx}
}

// EntryAttributes is entry decoded at level for !pte, on the walk of
// address.
func EntryAttributes(entry uint64, level PageTableLevel, _ uint64) PteAttributes {
	e := Entry(entry)
	bit := func(n uint) bool { return entry&(1<<n) != 0 }
	upperLevel := level == Ppe || level == Pde
	return NewPteAttributes(
		e.IsPresent(),
		upperLevel && e.IsLarge(),
		e.IsWritable(),
		e.IsUser(),
		e.IsNX(),
		e.Frame()>>12,
		PteMarks{
			CopyOnWrite:  bit(9),
			Global:       bit(8),
			Dirty:        bit(6),
			Accessed:     bit(5),
			CacheDisable: bit(4),
			WriteThrough: bit(3),
		},
	)
}

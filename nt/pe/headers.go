package pe

// A mapped PE image's headers decoded for !dh: the file and optional
// headers, data directories, section table, debug directory (with its
// CodeView record), and import descriptors; the export directory is read by
// ReadPeExports. Only what the headers point at is read, through a PeImage,
// so a paged-out or discarded directory is reported on its own instead of
// failing the dump. Ported from ntoseye's src/nt/pe/headers.rs; the header
// parsing ntoseye leaves to the pelite crate (PeView) is DecodeHeaders.

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jc-lab/go-minidump-parser/base"
)

// Data directory slots.
const (
	IMAGE_DIRECTORY_ENTRY_EXPORT         = 0
	IMAGE_DIRECTORY_ENTRY_IMPORT         = 1
	IMAGE_DIRECTORY_ENTRY_RESOURCE       = 2
	IMAGE_DIRECTORY_ENTRY_EXCEPTION      = 3
	IMAGE_DIRECTORY_ENTRY_SECURITY       = 4
	IMAGE_DIRECTORY_ENTRY_BASERELOC      = 5
	IMAGE_DIRECTORY_ENTRY_DEBUG          = 6
	IMAGE_DIRECTORY_ENTRY_ARCHITECTURE   = 7
	IMAGE_DIRECTORY_ENTRY_GLOBALPTR      = 8
	IMAGE_DIRECTORY_ENTRY_TLS            = 9
	IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG    = 10
	IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT   = 11
	IMAGE_DIRECTORY_ENTRY_IAT            = 12
	IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT   = 13
	IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14
	IMAGE_NUMBEROF_DIRECTORY_ENTRIES     = 16
)

const (
	IMAGE_NT_OPTIONAL_HDR32_MAGIC uint16 = 0x10b
	IMAGE_NT_OPTIONAL_HDR64_MAGIC uint16 = 0x20b

	IMAGE_FILE_DLL uint16 = 0x2000

	IMAGE_SCN_MEM_EXECUTE uint32 = 0x2000_0000
	IMAGE_SCN_MEM_READ    uint32 = 0x4000_0000
	IMAGE_SCN_MEM_WRITE   uint32 = 0x8000_0000

	IMAGE_DEBUG_TYPE_CODEVIEW uint32 = 2
)

// FileHeader is IMAGE_FILE_HEADER.
type FileHeader struct {
	Machine              uint16 `json:"machine"`
	NumberOfSections     uint16 `json:"number_of_sections"`
	TimeDateStamp        uint32 `json:"time_date_stamp"`
	PointerToSymbolTable uint32 `json:"pointer_to_symbol_table"`
	NumberOfSymbols      uint32 `json:"number_of_symbols"`
	SizeOfOptionalHeader uint16 `json:"size_of_optional_header"`
	Characteristics      uint16 `json:"characteristics"`
}

// MachineName is X64, X86, ARM64, ...
func (h *FileHeader) MachineName() string { return MachineName(h.Machine) }

// CharacteristicsNames are the IMAGE_FILE_* flags that are set in
// Characteristics.
func (h *FileHeader) CharacteristicsNames() []string { return FileCharacteristics(h.Characteristics) }

// IsDll reports whether IMAGE_FILE_DLL is set.
func (h *FileHeader) IsDll() bool { return h.Characteristics&IMAGE_FILE_DLL != 0 }

func (h FileHeader) MarshalJSON() ([]byte, error) {
	type plain FileHeader
	return json.Marshal(struct {
		plain
		MachineName          string   `json:"machine_name"`
		CharacteristicsNames []string `json:"characteristics_names"`
	}{plain(h), h.MachineName(), h.CharacteristicsNames()})
}

// OptionalHeader is IMAGE_OPTIONAL_HEADER32/64 (PE32 or PE32+), widened to
// one shape. BaseOfData exists only in the 32-bit header.
type OptionalHeader struct {
	Magic                   uint16   `json:"magic"`
	LinkerVersion           [2]uint8 `json:"-"`
	SizeOfCode              uint32   `json:"size_of_code"`
	SizeOfInitializedData   uint32   `json:"size_of_initialized_data"`
	SizeOfUninitializedData uint32   `json:"size_of_uninitialized_data"`
	// AddressOfEntryPoint is the RVA of the entry point; 0 if the image has
	// none.
	AddressOfEntryPoint uint32 `json:"entry_point_rva"`
	BaseOfCode          uint32 `json:"base_of_code"`
	// BaseOfData is only for PE32; nil for PE32+.
	BaseOfData *uint32 `json:"base_of_data"`
	// ImageBase is the preferred base address for which the image was
	// linked (in a mapped image, where the loader put it).
	ImageBase              uint64  `json:"image_base"`
	SectionAlignment       uint32  `json:"section_alignment"`
	FileAlignment          uint32  `json:"file_alignment"`
	OperatingSystemVersion Version `json:"-"`
	ImageVersion           Version `json:"-"`
	SubsystemVersion       Version `json:"-"`
	Win32VersionValue      uint32  `json:"win32_version_value"`
	SizeOfImage            uint32  `json:"size_of_image"`
	SizeOfHeaders          uint32  `json:"size_of_headers"`
	Checksum               uint32  `json:"checksum"`
	Subsystem              uint16  `json:"subsystem"`
	DllCharacteristics     uint16  `json:"dll_characteristics"`
	SizeOfStackReserve     uint64  `json:"size_of_stack_reserve"`
	SizeOfStackCommit      uint64  `json:"size_of_stack_commit"`
	SizeOfHeapReserve      uint64  `json:"size_of_heap_reserve"`
	SizeOfHeapCommit       uint64  `json:"size_of_heap_commit"`
	LoaderFlags            uint32  `json:"loader_flags"`
	NumberOfRvaAndSizes    uint32  `json:"number_of_rva_and_sizes"`
}

// LinkerVersionText is major.minor.
func (h *OptionalHeader) LinkerVersionText() string {
	return fmt.Sprintf("%d.%d", h.LinkerVersion[0], h.LinkerVersion[1])
}

// OperatingSystemVersionText is major.minor.
func (h *OptionalHeader) OperatingSystemVersionText() string {
	return VersionText(h.OperatingSystemVersion)
}

// ImageVersionText is major.minor.
func (h *OptionalHeader) ImageVersionText() string { return VersionText(h.ImageVersion) }

// SubsystemVersionText is major.minor.
func (h *OptionalHeader) SubsystemVersionText() string { return VersionText(h.SubsystemVersion) }

// SubsystemName is Native, Windows GUI, ...
func (h *OptionalHeader) SubsystemName() string { return SubsystemName(h.Subsystem) }

// DllCharacteristicsNames are the IMAGE_DLLCHARACTERISTICS_* flags that are
// set.
func (h *OptionalHeader) DllCharacteristicsNames() []string {
	return DllCharacteristics(h.DllCharacteristics)
}

func (h *OptionalHeader) IsPe32Plus() bool { return h.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC }

func (h OptionalHeader) MarshalJSON() ([]byte, error) {
	type plain OptionalHeader
	return json.Marshal(struct {
		plain
		LinkerVersion           string   `json:"linker_version"`
		OperatingSystemVersion  string   `json:"operating_system_version"`
		ImageVersion            string   `json:"image_version"`
		SubsystemVersion        string   `json:"subsystem_version"`
		SubsystemName           string   `json:"subsystem_name"`
		DllCharacteristicsNames []string `json:"dll_characteristics_names"`
	}{plain(h), h.LinkerVersionText(), h.OperatingSystemVersionText(), h.ImageVersionText(),
		h.SubsystemVersionText(), h.SubsystemName(), h.DllCharacteristicsNames()})
}

// DataDirectory is one IMAGE_DATA_DIRECTORY entry.
type DataDirectory struct {
	// Index is the slot of the entry in the directory table.
	Index int `json:"index"`
	// Name is Export, Import, Debug, ...
	Name string `json:"name"`
	// RVA is an RVA, except for the security directory, whose value is a
	// file offset (the certificate table is not mapped).
	RVA  uint32 `json:"rva"`
	Size uint32 `json:"size"`
}

// SectionHeader is one IMAGE_SECTION_HEADER.
type SectionHeader struct {
	Name        string `json:"name"`
	VirtualSize uint32 `json:"virtual_size"`
	// VirtualAddress is the RVA of the section.
	VirtualAddress       uint32 `json:"virtual_address"`
	SizeOfRawData        uint32 `json:"size_of_raw_data"`
	PointerToRawData     uint32 `json:"pointer_to_raw_data"`
	PointerToRelocations uint32 `json:"pointer_to_relocations"`
	PointerToLinenumbers uint32 `json:"pointer_to_linenumbers"`
	NumberOfRelocations  uint16 `json:"number_of_relocations"`
	NumberOfLinenumbers  uint16 `json:"number_of_linenumbers"`
	Characteristics      uint32 `json:"characteristics"`

	// rawName is the name's bytes before the first NUL, unconverted.
	rawName string
}

// CharacteristicsNames are the IMAGE_SCN_* flags that are set, then the
// alignment and the access, as WinDbg lists them.
func (s *SectionHeader) CharacteristicsNames() []string {
	return SectionCharacteristics(s.Characteristics)
}

// Section is the section as Module.sections lists it. (ntoseye builds it in
// its Python host, src/hosts/python/module.rs.)
func (s *SectionHeader) Section() Section {
	name := s.rawName
	if !utf8.ValidString(name) {
		name = ""
	}
	permission := func(flag uint32, letter byte) byte {
		if s.Characteristics&flag != 0 {
			return letter
		}
		return '-'
	}
	return Section{
		Name: name,
		RVA:  s.VirtualAddress,
		Size: max(s.VirtualSize, s.SizeOfRawData),
		Permissions: string([]byte{
			permission(IMAGE_SCN_MEM_READ, 'r'),
			permission(IMAGE_SCN_MEM_WRITE, 'w'),
			permission(IMAGE_SCN_MEM_EXECUTE, 'x'),
		}),
	}
}

func (s SectionHeader) MarshalJSON() ([]byte, error) {
	type plain SectionHeader
	return json.Marshal(struct {
		plain
		CharacteristicsNames []string `json:"characteristics_names"`
	}{plain(s), s.CharacteristicsNames()})
}

// Section is one PE section with its name, RVA, mapped size, and rwx
// permissions (Module.sections).
type Section struct {
	// Name is the section name (.text).
	Name string `json:"name"`
	// RVA is the offset of the section from the image base.
	RVA uint32 `json:"rva"`
	// Size is the mapped size of the section.
	Size uint32 `json:"size"`
	// Permissions are the mapped permissions as rwx, with - for a missing
	// permission.
	Permissions string `json:"permissions"`
}

// PeHeaders is everything in the header page.
type PeHeaders struct {
	File        FileHeader      `json:"file"`
	Optional    OptionalHeader  `json:"optional"`
	Directories []DataDirectory `json:"directories"`
	Sections    []SectionHeader `json:"sections"`
}

func (h *PeHeaders) IsPe32Plus() bool { return h.Optional.IsPe32Plus() }

// Directory is the data directory in slot index, if the header has that
// many. Its RVA and size may be zero (no such directory).
func (h *PeHeaders) Directory(index int) (DataDirectory, bool) {
	if index < 0 || index >= len(h.Directories) {
		return DataDirectory{}, false
	}
	return h.Directories[index], true
}

// DebugDirectoryEntry is one IMAGE_DEBUG_DIRECTORY entry.
type DebugDirectoryEntry struct {
	Characteristics  uint32
	TimeDateStamp    uint32
	Version          Version
	Kind             uint32
	SizeOfData       uint32
	AddressOfRawData uint32
	PointerToRawData uint32
}

// DiagnosticValue is a value, or why it could not be read: exactly one of
// Value and Error is set. A minimal local port of ntoseye's
// nt::target::DiagnosticValue.
type DiagnosticValue[T any] struct {
	Value *T      `json:"value"`
	Error *string `json:"error"`
}

// DiagnosticFromResult is the value of a (value, err) result, or the
// error's text.
func DiagnosticFromResult[T any](value T, err error) DiagnosticValue[T] {
	if err != nil {
		text := err.Error()
		return DiagnosticValue[T]{Error: &text}
	}
	return DiagnosticValue[T]{Value: &value}
}

// DebugRecord is one IMAGE_DEBUG_DIRECTORY entry as !dh shows it, with its
// CodeView record decoded when it is one.
type DebugRecord struct {
	Entry DebugDirectoryEntry
	// CodeView is the decoded CodeView record, or why it does not read. nil
	// for other entry types.
	CodeView *DiagnosticValue[CodeView]
}

// TypeName is cv, pogo, repro, ...
func (r *DebugRecord) TypeName() string { return DebugTypeName(r.Entry.Kind) }

func (r DebugRecord) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		CodeView         *DiagnosticValue[CodeView] `json:"codeview"`
		Type             uint32                     `json:"type"`
		TypeName         string                     `json:"type_name"`
		Characteristics  uint32                     `json:"characteristics"`
		TimeDateStamp    uint32                     `json:"time_date_stamp"`
		Version          string                     `json:"version"`
		SizeOfData       uint32                     `json:"size_of_data"`
		AddressOfRawData uint32                     `json:"address_of_raw_data"`
		PointerToRawData uint32                     `json:"pointer_to_raw_data"`
	}{r.CodeView, r.Entry.Kind, r.TypeName(), r.Entry.Characteristics, r.Entry.TimeDateStamp,
		VersionText(r.Entry.Version), r.Entry.SizeOfData, r.Entry.AddressOfRawData, r.Entry.PointerToRawData})
}

// ImportNameKind is how an import names what it imports.
type ImportNameKind int

const (
	// ImportByOrdinal imports an ordinal (ImportName.Ordinal).
	ImportByOrdinal ImportNameKind = iota
	// ImportByName imports a name (ImportName.Hint, ImportName.Name).
	ImportByName
	// ImportUnnamed: the descriptor has no import name table, and the IAT
	// the loader bound holds addresses rather than names: only the bound
	// address is known.
	ImportUnnamed
	// ImportUnreadable: the hint/name entry does not read;
	// ImportName.Error says why.
	ImportUnreadable
)

// ImportName is how an import names what it imports; Kind says which
// fields are set.
type ImportName struct {
	Kind    ImportNameKind
	Ordinal uint16
	Hint    uint16
	Name    string
	Error   string
}

// ImportEntry is one imported function: its import-name-table entry and the
// import address table slot beside it.
type ImportEntry struct {
	Name ImportName
	// Bound is the bound address in the import address table. nil if that
	// slot does not read.
	Bound *uint64
}

// ImportedName is the imported name. nil for an import by ordinal, or for an
// import that could not be read.
func (e *ImportEntry) ImportedName() *string {
	if e.Name.Kind != ImportByName {
		return nil
	}
	name := e.Name.Name
	return &name
}

// Hint is the export-name-table hint, for a named import.
func (e *ImportEntry) Hint() *uint16 {
	if e.Name.Kind != ImportByName {
		return nil
	}
	hint := e.Name.Hint
	return &hint
}

// Ordinal is the ordinal, for an import by ordinal.
func (e *ImportEntry) Ordinal() *uint16 {
	if e.Name.Kind != ImportByOrdinal {
		return nil
	}
	ordinal := e.Name.Ordinal
	return &ordinal
}

// ReadError is the reason the import name could not be read (the record's
// `error`).
func (e *ImportEntry) ReadError() *string {
	if e.Name.Kind != ImportUnreadable {
		return nil
	}
	text := e.Name.Error
	return &text
}

func (e ImportEntry) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Bound   *uint64 `json:"bound"`
		Name    *string `json:"name"`
		Hint    *uint16 `json:"hint"`
		Ordinal *uint16 `json:"ordinal"`
		Error   *string `json:"error"`
	}{e.Bound, e.ImportedName(), e.Hint(), e.Ordinal(), e.ReadError()})
}

// ImportDescriptor is one IMAGE_IMPORT_DESCRIPTOR, which identifies a DLL
// that the image imports from, and its entries.
type ImportDescriptor struct {
	// Name is the module imported from; nil when it does not read, and then
	// NameError says why.
	Name      *string `json:"name"`
	NameError *string `json:"name_error"`
	// OriginalFirstThunk is the import name table.
	OriginalFirstThunk uint32 `json:"import_name_table"`
	TimeDateStamp      uint32 `json:"time_date_stamp"`
	ForwarderChain     uint32 `json:"forwarder_chain"`
	// FirstThunk is the import address table.
	FirstThunk uint32        `json:"import_address_table"`
	Entries    []ImportEntry `json:"entries"`
	// Incomplete is why Entries stops short of the table's end: a thunk that
	// does not read, or no terminator within the bound. nil when the table
	// was read to its terminator.
	Incomplete *string `json:"incomplete"`
}

const (
	debugDirectoryEntrySize = 28
	importDescriptorSize    = 20
	// maxDebugDirectoryBytes: real images carry a handful of debug
	// entries; the size is guest data.
	maxDebugDirectoryBytes = 0x1000
	// Bounds on guest-controlled import tables: ntoskrnl imports from about
	// a dozen modules, a few hundred functions each.
	maxImportDescriptors     = 4096
	maxImportsPerDescriptor  = 65_536
	optionalHeader32FixedLen = 96
	optionalHeader64FixedLen = 112
)

var directoryNames = [16]string{
	"Export",
	"Import",
	"Resource",
	"Exception",
	"Security",
	"Base Relocation",
	"Debug",
	"Description",
	"Special",
	"Thread Storage",
	"Load Configuration",
	"Bound Import",
	"Import Address Table",
	"Delay Import",
	"COR20 Header",
	"Reserved",
}

func badPe(format string, args ...any) error {
	return base.Errorf("invalid PE headers: "+format, args...)
}

// DecodeHeaders decodes the file header, optional header, data directories,
// and section table from an image's header bytes (a header page, a whole
// mapped image, or a whole PE file: the headers lie at the start of each).
//
// It checks what pelite's PeView checks before ntoseye reads these: the DOS
// and NT signatures, a known optional header magic, and that the optional
// header, its data directories, and the section table lie inside headers.
// NumberOfRvaAndSizes above 16 is read as 16.
func DecodeHeaders(headers []byte) (*PeHeaders, error) {
	if len(headers) < 0x40 {
		return nil, badPe("%#x bytes is shorter than IMAGE_DOS_HEADER", len(headers))
	}
	if string(headers[:2]) != "MZ" {
		return nil, badPe("no MZ signature")
	}
	nt := int(base.ReadU32(headers, 0x3c))
	if nt+24+2 > len(headers) {
		return nil, badPe("e_lfanew %#x lies outside the %#x header bytes", nt, len(headers))
	}
	if string(headers[nt:nt+4]) != "PE\x00\x00" {
		return nil, badPe("no PE signature at e_lfanew %#x", nt)
	}
	fh := nt + 4
	file := FileHeader{
		Machine:              base.ReadU16(headers, fh),
		NumberOfSections:     base.ReadU16(headers, fh+2),
		TimeDateStamp:        base.ReadU32(headers, fh+4),
		PointerToSymbolTable: base.ReadU32(headers, fh+8),
		NumberOfSymbols:      base.ReadU32(headers, fh+12),
		SizeOfOptionalHeader: base.ReadU16(headers, fh+16),
		Characteristics:      base.ReadU16(headers, fh+18),
	}
	opt := nt + 24
	magic := base.ReadU16(headers, opt)
	var fixed int
	switch magic {
	case IMAGE_NT_OPTIONAL_HDR32_MAGIC:
		fixed = optionalHeader32FixedLen
	case IMAGE_NT_OPTIONAL_HDR64_MAGIC:
		fixed = optionalHeader64FixedLen
	default:
		return nil, badPe("unknown optional header magic %#x", magic)
	}
	if opt+fixed > len(headers) {
		return nil, badPe("the optional header runs past the %#x header bytes", len(headers))
	}
	u16 := func(offset int) uint16 { return base.ReadU16(headers, opt+offset) }
	u32 := func(offset int) uint32 { return base.ReadU32(headers, opt+offset) }
	u64 := func(offset int) uint64 { return base.ReadU64(headers, opt+offset) }
	optional := OptionalHeader{
		Magic:                   magic,
		LinkerVersion:           [2]uint8{headers[opt+2], headers[opt+3]},
		SizeOfCode:              u32(4),
		SizeOfInitializedData:   u32(8),
		SizeOfUninitializedData: u32(12),
		AddressOfEntryPoint:     u32(16),
		BaseOfCode:              u32(20),
		SectionAlignment:        u32(32),
		FileAlignment:           u32(36),
		OperatingSystemVersion:  Version{u16(40), u16(42)},
		ImageVersion:            Version{u16(44), u16(46)},
		SubsystemVersion:        Version{u16(48), u16(50)},
		Win32VersionValue:       u32(52),
		SizeOfImage:             u32(56),
		SizeOfHeaders:           u32(60),
		Checksum:                u32(64),
		Subsystem:               u16(68),
		DllCharacteristics:      u16(70),
	}
	if magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC {
		baseOfData := u32(24)
		optional.BaseOfData = &baseOfData
		optional.ImageBase = uint64(u32(28))
		optional.SizeOfStackReserve = uint64(u32(72))
		optional.SizeOfStackCommit = uint64(u32(76))
		optional.SizeOfHeapReserve = uint64(u32(80))
		optional.SizeOfHeapCommit = uint64(u32(84))
		optional.LoaderFlags = u32(88)
		optional.NumberOfRvaAndSizes = u32(92)
	} else {
		optional.ImageBase = u64(24)
		optional.SizeOfStackReserve = u64(72)
		optional.SizeOfStackCommit = u64(80)
		optional.SizeOfHeapReserve = u64(88)
		optional.SizeOfHeapCommit = u64(96)
		optional.LoaderFlags = u32(104)
		optional.NumberOfRvaAndSizes = u32(108)
	}
	count := int(min(optional.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES))
	directoryStart := opt + fixed
	if directoryStart+count*8 > len(headers) {
		return nil, badPe("the data directories run past the %#x header bytes", len(headers))
	}
	directories := make([]DataDirectory, count)
	for index := range directories {
		at := directoryStart + index*8
		directories[index] = DataDirectory{
			Index: index,
			Name:  directoryNames[index],
			RVA:   base.ReadU32(headers, at),
			Size:  base.ReadU32(headers, at+4),
		}
	}
	sectionStart := opt + int(file.SizeOfOptionalHeader)
	if sectionStart+int(file.NumberOfSections)*40 > len(headers) {
		return nil, badPe("the section table runs past the %#x header bytes", len(headers))
	}
	sections := make([]SectionHeader, file.NumberOfSections)
	for index := range sections {
		at := sectionStart + index*40
		raw := string(base.BeforeNul(headers[at : at+8]))
		sections[index] = SectionHeader{
			Name:                 strings.ToValidUTF8(raw, string(utf8.RuneError)),
			VirtualSize:          base.ReadU32(headers, at+8),
			VirtualAddress:       base.ReadU32(headers, at+12),
			SizeOfRawData:        base.ReadU32(headers, at+16),
			PointerToRawData:     base.ReadU32(headers, at+20),
			PointerToRelocations: base.ReadU32(headers, at+24),
			PointerToLinenumbers: base.ReadU32(headers, at+28),
			NumberOfRelocations:  base.ReadU16(headers, at+32),
			NumberOfLinenumbers:  base.ReadU16(headers, at+34),
			Characteristics:      base.ReadU32(headers, at+36),
			rawName:              raw,
		}
	}
	return &PeHeaders{File: file, Optional: optional, Directories: directories, Sections: sections}, nil
}

// ImageReadFunc reads length bytes at an RVA of an image and names what it
// reads (what) for its errors, as ReadImageBytes does.
type ImageReadFunc func(rva uint32, length int, what string) ([]byte, error)

// ReadDebugDirectory is the entries of the debug directory at rva (size
// bytes), read through read. An image without a debug directory has none.
func ReadDebugDirectory(rva, size uint32, read ImageReadFunc) ([]DebugDirectoryEntry, error) {
	if rva == 0 || size == 0 {
		return []DebugDirectoryEntry{}, nil
	}
	n := int(size)
	if n%debugDirectoryEntrySize != 0 || n > maxDebugDirectoryBytes {
		return nil, base.DebugInfo(fmt.Sprintf(
			"debug directory size %#x is not a multiple of %d bytes up to %#x",
			n, debugDirectoryEntrySize, maxDebugDirectoryBytes))
	}
	bytes, err := read(rva, n, "debug directory")
	if err != nil {
		return nil, err
	}
	entries := make([]DebugDirectoryEntry, 0, len(bytes)/debugDirectoryEntrySize)
	for at := 0; at+debugDirectoryEntrySize <= len(bytes); at += debugDirectoryEntrySize {
		entry := bytes[at : at+debugDirectoryEntrySize]
		entries = append(entries, DebugDirectoryEntry{
			Characteristics:  base.ReadU32(entry, 0),
			TimeDateStamp:    base.ReadU32(entry, 4),
			Version:          Version{base.ReadU16(entry, 8), base.ReadU16(entry, 10)},
			Kind:             base.ReadU32(entry, 12),
			SizeOfData:       base.ReadU32(entry, 16),
			AddressOfRawData: base.ReadU32(entry, 20),
			PointerToRawData: base.ReadU32(entry, 24),
		})
	}
	return entries, nil
}

// ReadCodeView is the CodeView record this entry points at, read through
// read (see ReadDebugDirectory); isCodeView=false when the entry is not a
// CodeView one.
func (e *DebugDirectoryEntry) ReadCodeView(read ImageReadFunc) (isCodeView bool, codeView CodeView, err error) {
	if e.Kind != IMAGE_DEBUG_TYPE_CODEVIEW {
		return false, CodeView{}, nil
	}
	if e.AddressOfRawData == 0 {
		return true, CodeView{}, base.DebugInfo("the CodeView record is not mapped (AddressOfRawData is 0)")
	}
	size := int(e.SizeOfData)
	if size > MaxCodeViewBytes {
		return true, CodeView{}, base.DebugInfo(fmt.Sprintf(
			"CodeView record size %#x exceeds %#x", size, MaxCodeViewBytes))
	}
	bytes, err := read(e.AddressOfRawData, size, "CodeView record")
	if err != nil {
		return true, CodeView{}, err
	}
	codeView, err = DecodeCodeView(bytes)
	return true, codeView, err
}

// DebugDirectory is the debug directory of image, each CodeView record
// decoded.
func DebugDirectory(image *PeImage, headers *PeHeaders) ([]DebugRecord, error) {
	directory, ok := headers.Directory(IMAGE_DIRECTORY_ENTRY_DEBUG)
	if !ok {
		return []DebugRecord{}, nil
	}
	read := func(rva uint32, length int, what string) ([]byte, error) {
		return ReadImageBytes(image, rva, length, what)
	}
	entries, err := ReadDebugDirectory(directory.RVA, directory.Size, read)
	if err != nil {
		return nil, err
	}
	records := make([]DebugRecord, 0, len(entries))
	for _, entry := range entries {
		record := DebugRecord{Entry: entry}
		if isCodeView, codeView, err := entry.ReadCodeView(read); isCodeView {
			value := DiagnosticFromResult(codeView, err)
			record.CodeView = &value
		}
		records = append(records, record)
	}
	return records, nil
}

// Imports is the import descriptors and their entries. Only a descriptor
// that does not read fails the directory; a module name, an import name, or
// a thunk that does not read is reported in its descriptor beside the rest.
func Imports(image *PeImage, headers *PeHeaders) ([]ImportDescriptor, error) {
	directory, ok := headers.Directory(IMAGE_DIRECTORY_ENTRY_IMPORT)
	descriptors := []ImportDescriptor{}
	if !ok || directory.RVA == 0 || directory.Size == 0 {
		return descriptors, nil
	}
	wide := headers.IsPe32Plus()
	for index := range maxImportDescriptors {
		offset := uint64(index * importDescriptorSize)
		if uint64(directory.RVA)+offset > 0xffff_ffff {
			return nil, base.DebugInfo("import directory overflows the image")
		}
		rva := directory.RVA + uint32(offset)
		bytes, err := ReadImageBytes(image, rva, importDescriptorSize, "import descriptor")
		if err != nil {
			return nil, err
		}
		u32At := func(offset int) uint32 { return base.ReadU32(bytes, offset) }
		originalFirstThunk, name, firstThunk := u32At(0), u32At(12), u32At(16)
		if firstThunk == 0 && originalFirstThunk == 0 && name == 0 {
			return descriptors, nil
		}
		entries, incomplete := importEntries(image, originalFirstThunk, firstThunk, wide)
		descriptor := ImportDescriptor{
			OriginalFirstThunk: originalFirstThunk,
			TimeDateStamp:      u32At(4),
			ForwarderChain:     u32At(8),
			FirstThunk:         firstThunk,
			Entries:            entries,
			Incomplete:         incomplete,
		}
		if moduleName, err := ReadImageCString(image, name, "import module name"); err != nil {
			text := err.Error()
			descriptor.NameError = &text
		} else {
			descriptor.Name = &moduleName
		}
		descriptors = append(descriptors, descriptor)
	}
	return nil, base.DebugInfo(fmt.Sprintf(
		"import directory has no terminating descriptor within %d entries", maxImportDescriptors))
}

// importEntries is a descriptor's entries, and why they stop short of the
// table's end if they do. Names come from the import name table
// (OriginalFirstThunk), which the loader leaves alone. Without one only the
// IAT is left, and in a loaded image it holds the addresses the loader
// bound, not names: its entries are ImportUnnamed.
func importEntries(image *PeImage, nameTable, addressTable uint32, wide bool) ([]ImportEntry, *string) {
	width := 4
	if wide {
		width = 8
	}
	thunk := func(table uint32, index int) (uint64, bool) {
		rva := uint64(table) + uint64(index*width)
		if rva > 0xffff_ffff {
			return 0, false
		}
		bytes, ok := image.Read(int(rva), width)
		if !ok {
			return 0, false
		}
		if wide {
			return base.GetU64(bytes, 0)
		}
		value, ok := base.GetU32(bytes, 0)
		return uint64(value), ok
	}
	table, what := addressTable, "import address table"
	if nameTable != 0 {
		table, what = nameTable, "import name table"
	}
	entries := []ImportEntry{}
	if table == 0 {
		return entries, nil
	}
	for index := range maxImportsPerDescriptor {
		value, ok := thunk(table, index)
		if !ok {
			why := fmt.Sprintf("%s entry %d (table at RVA %#x) is not resident", what, index, table)
			return entries, &why
		}
		if value == 0 {
			return entries, nil
		}
		if nameTable == 0 {
			bound := value
			entries = append(entries, ImportEntry{Name: ImportName{Kind: ImportUnnamed}, Bound: &bound})
			continue
		}
		entry := ImportEntry{Name: importName(image, value, wide)}
		if addressTable != 0 {
			if bound, ok := thunk(addressTable, index); ok {
				entry.Bound = &bound
			}
		}
		entries = append(entries, entry)
	}
	why := fmt.Sprintf("%s at RVA %#x has no terminator within %d entries", what, table, maxImportsPerDescriptor)
	return entries, &why
}

// importName is what an import name table entry names: an ordinal when its
// top bit is set, otherwise the RVA of a hint and a name.
func importName(image *PeImage, thunk uint64, wide bool) ImportName {
	ordinalFlag := uint64(1) << 31
	if wide {
		ordinalFlag = uint64(1) << 63
	}
	if thunk&ordinalFlag != 0 {
		return ImportName{Kind: ImportByOrdinal, Ordinal: uint16(thunk)}
	}
	rva := uint32(thunk & 0x7fff_ffff)
	hint, err := ReadImageBytes(image, rva, 2, "import hint")
	if err != nil {
		return ImportName{Kind: ImportUnreadable, Error: err.Error()}
	}
	name, err := ReadImageCString(image, rva+2, "import name")
	if err != nil {
		return ImportName{Kind: ImportUnreadable, Error: err.Error()}
	}
	return ImportName{Kind: ImportByName, Hint: base.ReadU16(hint, 0), Name: name}
}

// MachineName names an IMAGE_FILE_MACHINE_* value as !dh does.
func MachineName(machine uint16) string {
	switch machine {
	case 0x014c:
		return "X86"
	case 0x8664:
		return "X64"
	case 0xaa64:
		return "ARM64"
	case 0xa641:
		return "ARM64EC"
	case 0xa64e:
		return "ARM64X"
	case 0x01c4:
		return "ARMNT"
	case 0x0200:
		return "IA64"
	case 0:
		return "Unknown"
	}
	return "unrecognized"
}

// SubsystemName names an IMAGE_SUBSYSTEM_* value.
func SubsystemName(subsystem uint16) string {
	switch subsystem {
	case 0:
		return "Unknown"
	case 1:
		return "Native"
	case 2:
		return "Windows GUI"
	case 3:
		return "Windows CUI"
	case 5:
		return "OS/2 CUI"
	case 7:
		return "POSIX CUI"
	case 8:
		return "Native Win9x driver"
	case 9:
		return "Windows CE GUI"
	case 10:
		return "EFI application"
	case 11:
		return "EFI boot service driver"
	case 12:
		return "EFI runtime driver"
	case 13:
		return "EFI ROM"
	case 14:
		return "Xbox"
	case 16:
		return "Windows boot application"
	}
	return "unrecognized"
}

var debugTypeNames = [...]string{
	"unknown", "coff", "cv", "fpo", "misc", "exception", "fixup", "omap_to_src",
	"omap_from_src", "borland", "bbt", "clsid", "vc_feature", "pogo", "iltcg", "mpx",
	"repro", "embedded_pdb", "spgo", "pdb_checksum", "ex_dllcharacteristics",
}

// DebugTypeName names an IMAGE_DEBUG_TYPE_* value: cv, pogo, repro, ...
func DebugTypeName(kind uint32) string {
	if kind < uint32(len(debugTypeNames)) {
		return debugTypeNames[kind]
	}
	return "unrecognized"
}

type flagName struct {
	bit  uint32
	name string
}

var fileCharacteristics = []flagName{
	{0x0001, "Relocations stripped"},
	{0x0002, "Executable"},
	{0x0004, "Line numbers stripped"},
	{0x0008, "Symbols stripped"},
	{0x0010, "Aggressively trim working set"},
	{0x0020, "App can handle >2gb addresses"},
	{0x0080, "Bytes reversed (low)"},
	{0x0100, "32 bit word machine"},
	{0x0200, "Debug information stripped"},
	{0x0400, "Removable run from swap"},
	{0x0800, "Net run from swap"},
	{0x1000, "System"},
	{0x2000, "DLL"},
	{0x4000, "Uniprocessor only"},
	{0x8000, "Bytes reversed (high)"},
}

var dllCharacteristics = []flagName{
	{0x0020, "High entropy VA supported"},
	{0x0040, "Dynamic base"},
	{0x0080, "Force integrity"},
	{0x0100, "NX compatible"},
	{0x0200, "No isolation"},
	{0x0400, "No SEH"},
	{0x0800, "Do not bind"},
	{0x1000, "AppContainer"},
	{0x2000, "WDM driver"},
	{0x4000, "Guard"},
	{0x8000, "Terminal server aware"},
}

var sectionCharacteristics = []flagName{
	{0x0000_0008, "No pad"},
	{0x0000_0020, "Code"},
	{0x0000_0040, "Initialized Data"},
	{0x0000_0080, "Uninitialized Data"},
	{0x0000_0200, "Info"},
	{0x0000_0800, "Remove"},
	{0x0000_1000, "Comdat"},
	{0x0000_8000, "GP relative"},
	{0x0100_0000, "Extended relocations"},
	{0x0200_0000, "Discardable"},
	{0x0400_0000, "Not Cached"},
	{0x0800_0000, "Not Paged"},
	{0x1000_0000, "Shared"},
}

// flagNames is the named flags set in value, then any unnamed bits as one
// hex value.
func flagNames(value uint32, table []flagName) []string {
	names := []string{}
	var known uint32
	for _, flag := range table {
		known |= flag.bit
		if value&flag.bit != 0 {
			names = append(names, flag.name)
		}
	}
	if rest := value &^ known; rest != 0 {
		names = append(names, fmt.Sprintf("unknown bits %#x", rest))
	}
	return names
}

// FileCharacteristics names the IMAGE_FILE_* flags set in value.
func FileCharacteristics(value uint16) []string {
	return flagNames(uint32(value), fileCharacteristics)
}

// DllCharacteristics names the IMAGE_DLLCHARACTERISTICS_* flags set in
// value.
func DllCharacteristics(value uint16) []string {
	return flagNames(uint32(value), dllCharacteristics)
}

// SectionCharacteristics is a section's flags as WinDbg lists them: content
// and memory flags, the alignment, then its access (Execute Read Write).
func SectionCharacteristics(value uint32) []string {
	const alignMask uint32 = 0x00f0_0000
	access := []flagName{
		{IMAGE_SCN_MEM_EXECUTE, "Execute"},
		{IMAGE_SCN_MEM_READ, "Read"},
		{IMAGE_SCN_MEM_WRITE, "Write"},
	}
	known := alignMask
	for _, flag := range access {
		known |= flag.bit
	}
	names := flagNames(value&^known, sectionCharacteristics)
	switch align := (value & alignMask) >> 20; {
	case align == 0:
		names = append(names, "(no align specified)")
	case align <= 14:
		names = append(names, fmt.Sprintf("(%d byte align)", uint32(1)<<(align-1)))
	default:
		names = append(names, fmt.Sprintf("(invalid alignment %#x)", align))
	}
	var granted []string
	for _, flag := range access {
		if value&flag.bit != 0 {
			granted = append(granted, flag.name)
		}
	}
	switch {
	case len(granted) == 0:
		names = append(names, "No access")
	case len(granted) == 1 && granted[0] == "Read":
		names = append(names, "Read Only")
	default:
		names = append(names, strings.Join(granted, " "))
	}
	return names
}

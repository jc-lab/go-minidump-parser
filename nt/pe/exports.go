package pe

// The export directory of a mapped image. Ported from ntoseye's
// src/nt/pe.rs (read_pe_exports and its records).

import (
	"encoding/json"
	"fmt"

	"github.com/jc-lab/go-minidump-parser/base"
)

// ModuleExportInfo is one PE export (Module.exports, !dh -e), recovered
// from a module's mapped export directory. An export has a name or only an
// ordinal, and a forwarder has no address.
type ModuleExportInfo struct {
	Ordinal uint32 `json:"ordinal"`
	// Name is nil for an ordinal-only export.
	Name *string `json:"name"`
	// RVA is the RVA of the export. nil for a forwarder.
	RVA *uint32 `json:"rva"`
	// Address is the mapped address. nil for a forwarder.
	Address *base.VirtAddr `json:"address"`
	// Forwarder is the target of a forwarder (OTHER.Function).
	Forwarder *string `json:"forwarder"`
}

// Version is a major.minor version pair.
type Version struct {
	Major uint16
	Minor uint16
}

// VersionText is major.minor.
func VersionText(v Version) string { return fmt.Sprintf("%d.%d", v.Major, v.Minor) }

// ExportDirectory is IMAGE_EXPORT_DIRECTORY and the DLL name it points at.
type ExportDirectory struct {
	// Name is the DLL name that the directory records.
	Name                  string  `json:"name"`
	Characteristics       uint32  `json:"characteristics"`
	TimeDateStamp         uint32  `json:"time_date_stamp"`
	Version               Version `json:"-"`
	OrdinalBase           uint32  `json:"ordinal_base"`
	NumberOfFunctions     uint32  `json:"number_of_functions"`
	NumberOfNames         uint32  `json:"number_of_names"`
	AddressOfFunctions    uint32  `json:"address_of_functions"`
	AddressOfNames        uint32  `json:"address_of_names"`
	AddressOfNameOrdinals uint32  `json:"address_of_name_ordinals"`
}

// VersionText is major.minor (the record's `version`).
func (d *ExportDirectory) VersionText() string { return VersionText(d.Version) }

func (d ExportDirectory) MarshalJSON() ([]byte, error) {
	type plain ExportDirectory
	return json.Marshal(struct {
		plain
		Version string `json:"version"`
	}{plain(d), d.VersionText()})
}

// ImageExports is a mapped image's export directory and the exports it lists
// (!dh -e).
type ImageExports struct {
	// Directory is nil if the image has no exports.
	Directory *ExportDirectory   `json:"directory"`
	Exports   []ModuleExportInfo `json:"entries"`
}

// ReadPeExports reads the export directory and its named and ordinal-only
// exports from a mapped module image loaded at imageBase. The image remains
// lazy: only the export directory, address tables, and strings are fetched.
// A directory entry with a zero RVA or size (most drivers') means the image
// exports nothing.
func ReadPeExports(image *PeImage, imageBase base.VirtAddr) (*ImageExports, error) {
	const directorySize = 40
	const maxExports = 1_000_000

	headers, err := image.DecodeHeaders()
	if err != nil {
		return nil, err
	}
	entry, ok := headers.Directory(IMAGE_DIRECTORY_ENTRY_EXPORT)
	if !ok || entry.RVA == 0 || entry.Size == 0 {
		return &ImageExports{Exports: []ModuleExportInfo{}}, nil
	}
	directoryRva, directoryBytes := entry.RVA, entry.Size
	if directoryBytes < directorySize {
		return nil, base.DebugInfo(fmt.Sprintf(
			"export directory size %#x is shorter than IMAGE_EXPORT_DIRECTORY (%#x)",
			directoryBytes, directorySize))
	}
	data, err := ReadImageBytes(image, directoryRva, directorySize, "export directory")
	if err != nil {
		return nil, err
	}
	u32At := func(offset int) uint32 { return base.ReadU32(data, offset) }
	name, err := ReadImageCString(image, u32At(12), "export DLL name")
	if err != nil {
		return nil, err
	}
	directory := ExportDirectory{
		Name:                  name,
		Characteristics:       u32At(0),
		TimeDateStamp:         u32At(4),
		Version:               Version{base.ReadU16(data, 8), base.ReadU16(data, 10)},
		OrdinalBase:           u32At(16),
		NumberOfFunctions:     u32At(20),
		NumberOfNames:         u32At(24),
		AddressOfFunctions:    u32At(28),
		AddressOfNames:        u32At(32),
		AddressOfNameOrdinals: u32At(36),
	}
	ordinalBase := directory.OrdinalBase
	functionCount := int(directory.NumberOfFunctions)
	nameCount := int(directory.NumberOfNames)
	if functionCount > maxExports || nameCount > maxExports {
		return nil, base.DebugInfo("PE export count exceeds the safety bound")
	}

	functions, err := ReadImageBytes(image, directory.AddressOfFunctions, functionCount*4, "export address table")
	if err != nil {
		return nil, err
	}
	names, err := ReadImageBytes(image, directory.AddressOfNames, nameCount*4, "export name table")
	if err != nil {
		return nil, err
	}
	ordinals, err := ReadImageBytes(image, directory.AddressOfNameOrdinals, nameCount*2, "export ordinal table")
	if err != nil {
		return nil, err
	}
	namesByFunction := make(map[int][]string)
	for index := range nameCount {
		nameRva := base.ReadU32(names, index*4)
		functionIndex := int(base.ReadU16(ordinals, index*2))
		if functionIndex >= functionCount {
			return nil, base.DebugInfo(fmt.Sprintf(
				"PE export name index %d exceeds function count %d", functionIndex, functionCount))
		}
		exportName, err := ReadImageCString(image, nameRva, "export name")
		if err != nil {
			return nil, err
		}
		namesByFunction[functionIndex] = append(namesByFunction[functionIndex], exportName)
	}

	exports := []ModuleExportInfo{}
	forwarderEnd := saturatingAdd32(directoryRva, directoryBytes)
	for index := range functionCount {
		functionRva := base.ReadU32(functions, index*4)
		if functionRva == 0 {
			continue
		}
		ordinal := ordinalBase + uint32(index)
		if ordinal < ordinalBase {
			return nil, base.DebugInfo("PE export ordinal overflow")
		}
		var forwarder *string
		if functionRva >= directoryRva && functionRva < forwarderEnd {
			target, err := ReadImageCString(image, functionRva, "export forwarder")
			if err != nil {
				return nil, err
			}
			forwarder = &target
		}
		var rva *uint32
		var address *base.VirtAddr
		if forwarder == nil {
			value := functionRva
			rva = &value
			at := uint64(imageBase) + uint64(functionRva)
			if at < uint64(imageBase) {
				at = ^uint64(0)
			}
			mapped := base.VirtAddr(at)
			address = &mapped
		}
		exportNames := namesByFunction[index]
		delete(namesByFunction, index)
		if len(exportNames) == 0 {
			exports = append(exports, ModuleExportInfo{Ordinal: ordinal, RVA: rva, Address: address, Forwarder: forwarder})
			continue
		}
		for _, exportName := range exportNames {
			exportName := exportName
			exports = append(exports, ModuleExportInfo{
				Ordinal:   ordinal,
				Name:      &exportName,
				RVA:       rva,
				Address:   address,
				Forwarder: forwarder,
			})
		}
	}
	return &ImageExports{Directory: &directory, Exports: exports}, nil
}

// ExportAt is the export an RVA of the image falls in as far as the export
// table can tell, and the RVA's offset from it: of the exports with an
// address (not forwarders), the one with the greatest RVA at or below rva,
// a named one before an ordinal-only one at the same RVA. This is what
// labels an address module!Export+offset without a PDB; it cannot tell
// where an export's code ends, so a caller bounds rva by the module (or an
// executable section) first. ok=false when no export lies at or below rva.
// (A Go addition: ntoseye indexes exports in its symbol store.)
func (e *ImageExports) ExportAt(rva uint32) (export *ModuleExportInfo, offset uint32, ok bool) {
	for i := range e.Exports {
		candidate := &e.Exports[i]
		if candidate.RVA == nil || *candidate.RVA > rva {
			continue
		}
		if export == nil || *candidate.RVA > *export.RVA ||
			(*candidate.RVA == *export.RVA && export.Name == nil && candidate.Name != nil) {
			export = candidate
		}
	}
	if export == nil {
		return nil, 0, false
	}
	return export, rva - *export.RVA, true
}

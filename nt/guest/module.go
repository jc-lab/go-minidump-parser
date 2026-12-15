// Package guest holds what the target knows of the guest's loaded images.
// Ported from ntoseye's src/nt/guest.rs (ModuleInfo).
package guest

import (
	"strings"

	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

// ModuleInfo is a loaded module (kernel or process image), as its loader
// list records it.
//
// Unlike ntoseye's record, CodeView is part of the JSON form: it is the
// identity a later symbolization needs.
type ModuleInfo struct {
	// Name is the image name.
	Name string `json:"name"`
	// ShortName is the name without its extension, as nt! and lm name the
	// module (nt for the kernel).
	ShortName string `json:"short_name"`
	// Path is the full image path, if the loader recorded one.
	Path *string `json:"path"`
	// BaseAddress is the base address of the loaded image.
	BaseAddress base.VirtAddr `json:"base"`
	// Size is the size of the mapped image.
	Size uint32 `json:"size"`
	// Is32Bit is set for a module from a WOW64 process's 32-bit loader list.
	Is32Bit    bool           `json:"is_32bit"`
	EntryPoint *base.VirtAddr `json:"entry_point"`
	// TimeDateStamp is the PE timestamp, if the loader record contains one.
	TimeDateStamp *uint32 `json:"timestamp"`
	Checksum      *uint32 `json:"checksum"`
	// FileVersion is the file version from the version resource.
	FileVersion *string `json:"file_version"`
	// ProductVersion is the product version from the version resource.
	ProductVersion *string `json:"product_version"`
	// CodeView is the image's CodeView record when the module list itself
	// records it (a user-mode minidump's module stream) or the image header
	// was read, so its PDB is known.
	CodeView *pe.CodeView `json:"codeview"`
}

// NewModuleInfo is a module with only its name, base and size.
func NewModuleInfo(name string, baseAddress base.VirtAddr, size uint32) ModuleInfo {
	return ModuleInfo{
		Name:        name,
		ShortName:   DeriveShortName(name),
		BaseAddress: baseAddress,
		Size:        size,
	}
}

func (m ModuleInfo) WithTimeDateStamp(tds uint32) ModuleInfo {
	m.TimeDateStamp = &tds
	return m
}

func (m ModuleInfo) WithChecksum(cs uint32) ModuleInfo {
	m.Checksum = &cs
	return m
}

func (m ModuleInfo) WithVersionInfo(fileVersion, productVersion string) ModuleInfo {
	m.FileVersion = &fileVersion
	m.ProductVersion = &productVersion
	return m
}

// EndAddress is the address after the last byte of the image.
func (m *ModuleInfo) EndAddress() base.VirtAddr {
	end := uint64(m.BaseAddress) + uint64(m.Size)
	if end < uint64(m.BaseAddress) {
		end = ^uint64(0)
	}
	return base.VirtAddr(end)
}

// ContainsAddress reports whether address is within the image.
func (m *ModuleInfo) ContainsAddress(address base.VirtAddr) bool {
	return address >= m.BaseAddress && address < m.EndAddress()
}

// DeriveShortName is a module's lowercase name without its extension, with
// the kernel's and hypervisor's image names folded to nt and hv.
func DeriveShortName(name string) string {
	filename := name
	if i := strings.LastIndexAny(filename, `\/`); i >= 0 {
		filename = filename[i+1:]
	}
	withoutExt := filename
	if i := strings.LastIndex(filename, "."); i >= 0 {
		withoutExt = filename[:i]
	}
	lowered := strings.ToLower(withoutExt)
	switch lowered {
	case "ntoskrnl", "ntkrnlmp", "ntkrnlpa", "ntkrpamp":
		return "nt"
	case "hvix64", "hvax64", "hvaa64":
		return "hv"
	}
	return lowered
}

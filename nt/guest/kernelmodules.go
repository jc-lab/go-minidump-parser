package guest

import (
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
)

// Walking the kernel's loaded-module list without a PDB.
//
// ntoseye walks PsLoadedModuleList with the _KLDR_DATA_TABLE_ENTRY layout
// from the kernel PDB (src/nt/guest/modules.rs, walk_kernel_modules). This
// file is not a port: it reads only the leading fields of the record, which
// have kept their offsets on every 64-bit Windows (AMD64 and ARM64) since
// the structure was introduced, and takes what moves between releases
// (TimeDateStamp, CheckSum) from the image's own PE header instead.
//
//	+0x000 InLoadOrderLinks : _LIST_ENTRY
//	+0x030 DllBase          : Ptr64
//	+0x038 EntryPoint       : Ptr64
//	+0x040 SizeOfImage      : Uint4B
//	+0x048 FullDllName      : _UNICODE_STRING
//	+0x058 BaseDllName      : _UNICODE_STRING
const (
	kldrDllBase     = 0x30
	kldrEntryPoint  = 0x38
	kldrSizeOfImage = 0x40
	kldrFullDllName = 0x48
	kldrBaseDllName = 0x58
	kldrRecordBytes = 0x68
)

// MaxLoaderModules caps a loader-list walk, so a cyclic or corrupt list
// cannot spin forever (src/nt/guest/modules.rs MAX_LOADER_MODULES).
const MaxLoaderModules = 1000

// UnknownModuleName names a module whose record holds no name.
const UnknownModuleName = "<unknown>"

// maxUnicodeStringBytes bounds a UNICODE_STRING read (Length is a u16).
const maxUnicodeStringBytes = 0xffff

// KernelModuleWalk is the result of a PDB-free PsLoadedModuleList walk.
type KernelModuleWalk struct {
	Modules []ModuleInfo `json:"modules"`
	// Complete is true when the walk came back to the list head through
	// entries that all read; false when it stopped at a read fault, a
	// cycle, or the entry cap.
	Complete bool `json:"complete"`
	// Error says why an incomplete walk stopped.
	Error *string `json:"error"`
}

// WalkKernelModulesNoPdb walks the kernel module list at head (the address
// of PsLoadedModuleList: a dump header's PsLoadedModuleList, or
// KDDEBUGGER_DATA64.PsLoadedModuleList) through memory, reading the stable
// prefix of each _KLDR_DATA_TABLE_ENTRY. Each module is then completed from
// its PE header when that is readable (see EnrichFromImage).
func WalkKernelModulesNoPdb(memory base.MemoryReader, head base.VirtAddr) KernelModuleWalk {
	walk := KernelModuleWalk{Modules: []ModuleInfo{}}
	fail := func(format string, args ...any) KernelModuleWalk {
		message := base.Errorf(format, args...).Error()
		walk.Error = &message
		return walk
	}
	first, err := readPointer(memory, head)
	if err != nil {
		return fail("PsLoadedModuleList %#x does not read: %v", uint64(head), err)
	}
	if first == 0 {
		return fail("PsLoadedModuleList %#x is empty (the list is not built yet)", uint64(head))
	}
	seen := map[base.VirtAddr]bool{}
	entry := first
	for len(walk.Modules) < MaxLoaderModules {
		if entry == head {
			walk.Complete = true
			return walk
		}
		if seen[entry] {
			return fail("the list loops back to %#x before reaching its head", uint64(entry))
		}
		seen[entry] = true
		record := make([]byte, kldrRecordBytes)
		if err := memory.ReadVirtual(entry, record); err != nil {
			return fail("loader entry %#x does not read: %v", uint64(entry), err)
		}
		if module, ok := moduleFromRecord(memory, record); ok {
			EnrichFromImage(memory, &module)
			walk.Modules = append(walk.Modules, module)
		}
		entry = base.VirtAddr(base.ReadU64(record, 0))
	}
	return fail("stopped after %d entries", MaxLoaderModules)
}

func moduleFromRecord(memory base.MemoryReader, record []byte) (ModuleInfo, bool) {
	dllBase := base.VirtAddr(base.ReadU64(record, kldrDllBase))
	if dllBase == 0 {
		return ModuleInfo{}, false
	}
	size := base.ReadU32(record, kldrSizeOfImage)
	loaderName, _ := readUnicodeString(memory, record[kldrBaseDllName:])
	fullPath, _ := readUnicodeString(memory, record[kldrFullDllName:])
	info := NewModuleInfo(recordModuleName(loaderName, fullPath), dllBase, size)
	if fullPath != "" {
		info.Path = &fullPath
	}
	if entryPoint := base.VirtAddr(base.ReadU64(record, kldrEntryPoint)); entryPoint != 0 {
		info.EntryPoint = &entryPoint
	}
	return info, true
}

// recordModuleName is the module's display name: the image file, as
// WinDbg's lm names it, falling back to the loader's BaseDllName and then
// UnknownModuleName (src/nt/guest/modules.rs record_module_name).
func recordModuleName(loaderName, fullPath string) string {
	if fullPath != "" {
		file := fullPath
		for i := len(file) - 1; i >= 0; i-- {
			if file[i] == '\\' || file[i] == '/' {
				file = file[i+1:]
				break
			}
		}
		if file != "" {
			return file
		}
	}
	if loaderName != "" {
		return loaderName
	}
	return UnknownModuleName
}

// EnrichFromImage completes module from its PE header in memory, where it
// is readable: TimeDateStamp and CheckSum (when the loader record did not
// give them), the CodeView record that names its PDB, and the version
// resource. Every part is best-effort; a paged-out header leaves module as
// it was.
func EnrichFromImage(memory base.MemoryReader, module *ModuleInfo) {
	image, err := pe.OpenPeImage(memory, module.BaseAddress)
	if err != nil {
		return
	}
	if headers, err := image.DecodeHeaders(); err == nil {
		if module.TimeDateStamp == nil && headers.File.TimeDateStamp != 0 {
			tds := headers.File.TimeDateStamp
			module.TimeDateStamp = &tds
		}
		if module.Checksum == nil {
			checksum := headers.Optional.Checksum
			module.Checksum = &checksum
		}
	}
	if module.CodeView == nil {
		if cv, err := image.CodeView(); err == nil && cv != nil {
			module.CodeView = cv
		}
	}
	if module.FileVersion == nil {
		if file, product, ok := pe.ReadPeVersionInfo(module.BaseAddress, memory); ok {
			module.FileVersion = &file
			module.ProductVersion = &product
		}
	}
}

func readPointer(memory base.MemoryReader, address base.VirtAddr) (base.VirtAddr, error) {
	var buf [8]byte
	if err := memory.ReadVirtual(address, buf[:]); err != nil {
		return 0, err
	}
	return base.VirtAddr(base.ReadU64(buf[:], 0)), nil
}

// readUnicodeString reads the UNICODE_STRING at the start of field (a
// 64-bit one: Length, MaximumLength, padding, Buffer).
func readUnicodeString(memory base.MemoryReader, field []byte) (string, error) {
	length := int(base.ReadU16(field, 0))
	buffer := base.VirtAddr(base.ReadU64(field, 8))
	if length == 0 || buffer == 0 {
		return "", nil
	}
	if length > maxUnicodeStringBytes {
		length = maxUnicodeStringBytes
	}
	text := make([]byte, length&^1)
	if err := memory.ReadVirtual(buffer, text); err != nil {
		return "", err
	}
	return base.Utf16leLossy(text), nil
}

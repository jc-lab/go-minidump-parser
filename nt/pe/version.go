package pe

// The version resource (VS_FIXEDFILEINFO) of an image in guest memory.
// Ported from ntoseye's src/nt/pe.rs.

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/jc-lab/go-minidump-parser/base"
)

const (
	RT_VERSION                 uint32 = 16
	VS_FIXEDFILEINFO_SIGNATURE uint32 = 0xFEEF04BD
)

// ReadPeVersionInfo reads VS_FIXEDFILEINFO from the resource section of the
// PE image at baseAddress in guest memory, as its file and product version
// strings (see ReadPeFixedFileInfo).
func ReadPeVersionInfo(baseAddress base.VirtAddr, memory base.MemoryReader) (fileVersion, productVersion string, ok bool) {
	info, ok := ReadPeFixedFileInfo(baseAddress, memory)
	if !ok {
		return "", "", false
	}
	fileVersion, productVersion = VersionStrings(&info)
	return fileVersion, productVersion, true
}

// ReadPeFixedFileInfo reads VS_FIXEDFILEINFO, its 13 words, from the
// resource section of the PE image at baseAddress in guest memory.
//
// Reads only the header page and the .rsrc section (not the full image).
// ok=false if the image has no resources, the resource section is paged
// out, or no RT_VERSION resource is present.
func ReadPeFixedFileInfo(baseAddress base.VirtAddr, memory base.MemoryReader) ([13]uint32, bool) {
	var none [13]uint32
	page, err := ReadPeHeaderPage(baseAddress, memory)
	if err != nil {
		return none, false
	}
	headers, err := DecodeHeaders(page)
	if err != nil {
		return none, false
	}
	rsrcDir, ok := headers.Directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)
	if !ok {
		return none, false
	}
	rsrcRva := rsrcDir.RVA
	rsrcSize := min(int(rsrcDir.Size), 256*1024)
	if rsrcSize < 16 {
		return none, false
	}

	rsrc := make([]byte, rsrcSize)
	if err := memory.ReadVirtual(baseAddress+base.VirtAddr(rsrcRva), rsrc); err != nil {
		return none, false
	}

	dataEntry, ok := findRtVersionDataEntry(rsrc, rsrcRva)
	if !ok {
		return none, false
	}
	verRva, ok := base.GetU32(rsrc, dataEntry)
	if !ok {
		return none, false
	}
	verSize32, ok := base.GetU32(rsrc, dataEntry+4)
	if !ok {
		return none, false
	}
	verSize := int(verSize32)
	if verSize < 52 || verSize > 32*1024 {
		return none, false
	}
	if verRva < rsrcRva {
		return none, false
	}
	offset := int(verRva - rsrcRva)
	if offset+verSize > len(rsrc) {
		return none, false
	}
	return fixedFileInfo(rsrc[offset : offset+verSize])
}

// findRtVersionDataEntry navigates the resource directory tree (3 levels)
// to the IMAGE_RESOURCE_DATA_ENTRY of the first RT_VERSION resource, and
// returns its offset within rsrc (the entry holds the RVA and size of the
// VS_VERSION_INFO blob).
func findRtVersionDataEntry(rsrc []byte, rsrcRva uint32) (int, bool) {
	// Level 0: root directory, the type entry for RT_VERSION.
	typeEntry, ok := findResourceIDEntry(rsrc, 0, RT_VERSION)
	if !ok {
		return 0, false
	}
	// Level 1: name directory, its first entry.
	nameEntry, ok := firstResourceEntry(rsrc, typeEntry)
	if !ok {
		return 0, false
	}
	// Level 2: language directory, its first entry.
	langEntry, ok := firstResourceEntry(rsrc, nameEntry)
	if !ok {
		return 0, false
	}
	// The language entry points at a data entry (bit 31 clear).
	if langEntry&0x8000_0000 != 0 {
		return 0, false
	}
	dataEntry := int(langEntry)
	if dataEntry+16 > len(rsrc) {
		return 0, false
	}
	// The RVA should fall within the resource section.
	rva, ok := base.GetU32(rsrc, dataEntry)
	if !ok || rva < rsrcRva || int(rva-rsrcRva) >= len(rsrc) {
		return 0, false
	}
	return dataEntry, true
}

// findResourceIDEntry scans the IMAGE_RESOURCE_DIRECTORY at dirOff for an
// entry with the resource ID targetID, and returns the entry's
// OffsetToData/OffsetToDirectory (with the high bit preserved).
func findResourceIDEntry(rsrc []byte, dirOff int, targetID uint32) (uint32, bool) {
	if dirOff+16 > len(rsrc) {
		return 0, false
	}
	numNamed, ok := base.GetU16(rsrc, dirOff+12)
	if !ok {
		return 0, false
	}
	numID, ok := base.GetU16(rsrc, dirOff+14)
	if !ok {
		return 0, false
	}
	entriesStart := dirOff + 16
	for i := int(numNamed); i < int(numNamed)+int(numID); i++ {
		entryOff := entriesStart + i*8
		id, ok := base.GetU32(rsrc, entryOff)
		if !ok {
			return 0, false
		}
		if id == targetID {
			return base.GetU32(rsrc, entryOff+4)
		}
	}
	return 0, false
}

// firstResourceEntry is the OffsetToData of the first entry of the
// directory parentEntry points at (which must have bit 31 set for a
// subdirectory).
func firstResourceEntry(rsrc []byte, parentEntry uint32) (uint32, bool) {
	if parentEntry&0x8000_0000 == 0 {
		return 0, false
	}
	dirOff := int(parentEntry & 0x7FFF_FFFF)
	if dirOff+16 > len(rsrc) {
		return 0, false
	}
	numNamed, ok := base.GetU16(rsrc, dirOff+12)
	if !ok {
		return 0, false
	}
	numID, ok := base.GetU16(rsrc, dirOff+14)
	if !ok {
		return 0, false
	}
	if int(numNamed)+int(numID) == 0 {
		return 0, false
	}
	return base.GetU32(rsrc, dirOff+16+4)
}

// fixedFileInfo is the 13 words of the VS_FIXEDFILEINFO in a VS_VERSIONINFO
// blob.
func fixedFileInfo(data []byte) ([13]uint32, bool) {
	var words [13]uint32
	var signature [4]byte
	binary.LittleEndian.PutUint32(signature[:], VS_FIXEDFILEINFO_SIGNATURE)
	pos := bytes.Index(data, signature[:])
	if pos < 0 || pos+52 > len(data) {
		return words, false
	}
	for index := range words {
		words[index] = base.ReadU32(data, pos+index*4)
	}
	return words, true
}

// VersionStrings is the file and product versions of a VS_FIXEDFILEINFO, as
// major.minor.build.revision: each MS word holds major and minor, each LS
// word build and revision.
func VersionStrings(info *[13]uint32) (fileVersion, productVersion string) {
	version := func(ms, ls uint32) string {
		return fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&0xffff, ls>>16, ls&0xffff)
	}
	return version(info[2], info[3]), version(info[4], info[5])
}

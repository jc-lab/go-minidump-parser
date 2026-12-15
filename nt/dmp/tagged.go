package dmp

// The tagged blocks that bugcheck callbacks add to a crash dump
// (KbCallbackSecondaryDumpData), which WinDbg's .enumtag lists and its
// !blackbox* commands decode. Ported from ntoseye's src/nt/dmp/tagged.rs.
//
// The region starts with a DumpBlob file header (signature, header size,
// NtBuildNumber) and holds one block after another: a header (its size, the
// GUID tag, the data size and the padding before and after the data), then
// the data. It follows the last page of a full or kernel dump, and the
// triage data (SizeOfDump) of a minidump. A header that is not a block
// header ends it, as WinDbg stops there too.

import (
	"bytes"

	"github.com/jc-lab/go-minidump-parser/base"
)

var fileSignature = []byte("DumpBlob")

const (
	fileHeaderSize  = 0x10
	blockHeaderSize = 0x20
)

// TaggedBlock is one block: the GUID its writer tags it with, as it lies
// in memory, and its data, copied out of the dump.
type TaggedBlock struct {
	Tag  [16]byte
	Data []byte
}

// TagText is the tag as {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}.
func (b *TaggedBlock) TagText() string {
	return FormatGUID(&b.Tag, GuidBraced)
}

// TaggedBlocksAt is the blocks of the region at offset in the dump file
// file; none when no DumpBlob header is there.
func TaggedBlocksAt(file []byte, offset uint64) []TaggedBlock {
	if offset > uint64(len(file)) {
		return nil
	}
	region := file[offset:]
	if !bytes.HasPrefix(region, fileSignature) {
		return nil
	}
	return ParseTaggedBlocks(region)
}

// ParseTaggedBlocks is the blocks of a region that starts with its DumpBlob
// header.
func ParseTaggedBlocks(region []byte) []TaggedBlock {
	headerSize, _ := base.GetU32(region, 8)
	offset := max(uint64(headerSize), fileHeaderSize)
	size := uint64(len(region))
	var blocks []TaggedBlock
	for offset+blockHeaderSize <= size {
		header := region[offset : offset+blockHeaderSize]
		headerSize := uint64(base.ReadU32(header, 0))
		if headerSize < blockHeaderSize {
			break
		}
		var tag [16]byte
		copy(tag[:], header[4:20])
		dataSize := uint64(base.ReadU32(header, 20))
		prePad := uint64(base.ReadU32(header, 24))
		postPad := uint64(base.ReadU32(header, 28))
		// Each term is at most 2^32, so the sums do not wrap.
		start := offset + headerSize + prePad
		end := start + dataSize
		if end > size {
			break
		}
		blocks = append(blocks, TaggedBlock{
			Tag:  tag,
			Data: bytes.Clone(region[start:end]),
		})
		offset = end + postPad
	}
	return blocks
}

// KnownTag is the global that holds a tag in its writer's image, and what
// the block holds, for the tags Windows itself writes.
type KnownTag struct {
	Owner string
	Holds string
}

// guid is text, a braced GUID ({xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}), as
// it lies in memory, for tags spelled the way Windows documents them.
func guid(text string) [16]byte {
	// Where each byte's two hex digits start in the text: the first three
	// groups are little-endian integers, the last two plain bytes.
	digits := [16]int{7, 5, 3, 1, 12, 10, 17, 15, 20, 22, 25, 27, 29, 31, 33, 35}
	nibble := func(digit byte) byte {
		switch {
		case digit >= '0' && digit <= '9':
			return digit - '0'
		case digit >= 'a' && digit <= 'f':
			return digit - 'a' + 10
		case digit >= 'A' && digit <= 'F':
			return digit - 'A' + 10
		}
		panic("not a hex digit")
	}
	if len(text) != 38 || text[0] != '{' || text[37] != '}' {
		panic("not a braced GUID: " + text)
	}
	var out [16]byte
	for index, at := range digits {
		out[index] = nibble(text[at])<<4 | nibble(text[at+1])
	}
	return out
}

var (
	// BsdTag is nt!PopBlackBoxBsdGuid: the boot status data.
	BsdTag = guid("{f57308df-cc45-4e01-ad76-29a4ebb010ec}")
	// NtfsTag is nt!PopBlackBoxNtfsGuid: NTFS's timeout records.
	NtfsTag = guid("{00afe9c4-940d-4213-8016-cd3719b5bc20}")
	// PnpTag is nt!PopBlackBoxPnpGuid: the PnP event in progress.
	PnpTag = guid("{b7631941-532a-4cd6-b1b1-edb5917d4557}")
	// WinlogonTag is nt!PopBlackBoxWinLogonGuid: winlogon's state.
	WinlogonTag = guid("{80cc79cf-a719-4af1-bf97-fe29ff76ebc1}")
	// PciTag is pci!PCI_CFG_RECORD_GUID: the PCI configuration snapshot.
	PciTag = guid("{9276c055-eb87-425c-b8b5-04e4d247f6cd}")
	// EtwDumpDataTag is nt!EtwSecondaryDumpDataGuid: the ETW sessions'
	// buffers.
	EtwDumpDataTag = guid("{2b88b710-1c93-4f7c-b06c-655ecc50decc}")
	// WdfDumpLogTag is wdf01000!WdfDumpGuid: the IFR log Wdf01000 copies
	// into a crash dump.
	WdfDumpLogTag = guid("{54c84888-01d1-4c1e-bed6-282c98241303}")
	// WdfDumpDriversTag is wdf01000!WdfDumpGuid2: Wdf01000's list of client
	// drivers.
	WdfDumpDriversTag = guid("{f87e4a4c-c5a1-4d2f-bff0-d5de63a5e4c3}")
)

type knownTagEntry struct {
	tag          [16]byte
	owner, holds string
}

// knownTags is each tag, the symbol that holds it in its writer's image
// or, where the GUID has no symbol, the bugcheck callback that writes it
// (read off the images in a Windows 11 26100 dump), and what the block
// holds.
var knownTags = []knownTagEntry{
	{BsdTag, "nt!PopBlackBoxBsdGuid", "boot status data (!blackboxbsd)"},
	{NtfsTag, "nt!PopBlackBoxNtfsGuid", "NTFS blackbox (!blackboxntfs)"},
	{PnpTag, "nt!PopBlackBoxPnpGuid", "PnP blackbox (!blackboxpnp)"},
	{WinlogonTag, "nt!PopBlackBoxWinLogonGuid", "winlogon blackbox (!blackboxwinlogon)"},
	{guid("{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}"), "nt!PopBlackBoxCodeIntegrityGuid", "code integrity blackbox"},
	{PciTag, "pci!PCI_CFG_RECORD_GUID", "PCI configuration (!blackboxpci)"},
	{guid("{2b4ae195-a64d-4f04-8ede-7e4f981bd42a}"), "nt!GUID_TRIAGEDUMP_DATA", "triage data blocks"},
	{EtwDumpDataTag, "nt!EtwSecondaryDumpDataGuid", "ETW sessions' buffers (!wmitrace.strdump)"},
	{guid("{b0692a5e-6b7b-4073-8a7c-604e35032970}"), "nt!HvlSkCrashdumpGuid", "secure kernel crash data"},
	{guid("{5bc8704a-6cb7-4378-ac72-ad06e2416e4a}"), "nt!CarSecondaryDataGuid", "CAR secondary data"},
	{WdfDumpLogTag, "wdf01000!WdfDumpGuid", "KMDF driver's IFR log (!wdfkd.wdfcrashdump)"},
	{WdfDumpDriversTag, "wdf01000!WdfDumpGuid2", "KMDF client drivers (!wdfkd.wdfcrashdump loader)"},
	{guid("{c939c73b-17dc-4a44-904c-e2d987f52649}"), "storport!GUID_STORPORT_PAGING_DEVICE_DUMP", "StorPort paging device"},
	{guid("{da82441d-7142-4bc1-b844-0807c5a4b67f}"), "storport!GUID_DEVICEDUMP_DRIVER_STORAGE_PORT", "StorPort device dump"},
	{guid("{270a33fd-3da6-460d-ba89-3c1bae21e39b}"), "watchdog!WdDxgkSecondaryDataGUID", "display (dxgkrnl) state"},
	{guid("{65755a40-f146-43ea-8c91-36b85728fd35}"), "crashdmp!CRASHDUMP_GUID_ID", "crash dump driver"},
	{guid("{00dae7ca-6833-45c5-b147-bdaed7b61fd6}"), "hvservice!HbEvtSystemDiagLogCrashdumpAreaGuid", "Hyper-V boot event log"},
	{guid("{bc5c008f-1e3a-44d7-988d-86f6884c6758}"), "mssmbios!SMBiosGuidSMBios", "SMBIOS tables"},
	{guid("{6c7ac389-4313-47dc-9f34-a8800a0fb56c}"), "mssmbios!SMBiosGuidBios", "BIOS registry values"},
	{guid("{d03dc06f-d88e-44c5-ba2a-fae035172d19}"), "mssmbios!SMBiosGuidRegisters", "processor registers"},
	{guid("{e83b40d2-b0a0-4842-abea-71c9e3463dd1}"), "mssmbios!SMBiosGuidAcpi", "ACPI tables"},
	{guid("{9282756a-ab95-4d24-a137-ecddc5de53f5}"), "nt!PspVsmLogBugCheckCallback", "VSM (secure kernel) failure log"},
	{guid("{0f1f53f3-561f-42e7-bdb4-ba8e66b726d5}"), "nt!CmFcpSecondaryMultiPartDumpDataCallback", "feature configuration data"},
}

// FindKnownTag is what Windows writes under tag, when it is one of its own
// (ntoseye's known_tag).
func FindKnownTag(tag *[16]byte) (KnownTag, bool) {
	for _, known := range knownTags {
		if known.tag == *tag {
			return KnownTag{Owner: known.owner, Holds: known.holds}, true
		}
	}
	return KnownTag{}, false
}

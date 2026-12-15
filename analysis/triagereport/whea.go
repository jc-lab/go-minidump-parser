package triagereport

import (
	"fmt"

	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/bugchecks"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
)

// WHEA findings: the error-record address a machine-check bugcheck carries
// and the bounded decoding of that WHEA_ERROR_RECORD. Ported from
// src/analysis/triage_report/whea.rs.

func wheaWithoutMemory(bugcheck *bugchecks.BugcheckAnalysis) *WheaFinding {
	switch bugcheck.Code {
	case 0x0000_0124:
		var address *uint64
		if len(bugcheck.Args) > 1 && bugcheck.Args[1].Value != 0 {
			address = ptr(bugcheck.Args[1].Value)
		}
		reason := "bugcheck parameter 2 does not contain a WHEA_ERROR_RECORD address"
		if address != nil {
			reason = "WHEA_ERROR_RECORD bytes were not read"
		}
		return &WheaFinding{RecordAddress: address, State: wheaUnavailable(reason)}
	case 0x0000_0122:
		return &WheaFinding{
			State: wheaUnavailable("WHEA_INTERNAL_ERROR does not record a WHEA_ERROR_RECORD address"),
		}
	}
	return nil
}

const (
	wheaHeaderSize            = 128
	wheaSectionDescriptorSize = 72
	wheaMaxRecordSize         = 1024 * 1024
	wheaRecordSignature       = 0x5245_5043
	wheaRecordSignatureEnd    = 0xffff_ffff
	wheaSupportedRevision     = 0x0210
)

func decodeWheaRecord(memory base.MemoryReader, address uint64) WheaRecordState {
	var header [wheaHeaderSize]byte
	if err := memory.ReadVirtual(base.VirtAddr(address), header[:]); err != nil {
		return wheaUnavailable(fmt.Sprintf("WHEA_ERROR_RECORD header is not captured: %v", err))
	}
	return decodeWheaHeaderAndRead(memory, address, &header)
}

func decodeWheaHeaderAndRead(memory base.MemoryReader, address uint64, header *[wheaHeaderSize]byte) WheaRecordState {
	if signature := base.ReadU32(header[:], 0); signature != wheaRecordSignature {
		return wheaMalformed(fmt.Sprintf("invalid WHEA signature 0x%08x", signature))
	}
	revision := base.ReadU16(header[:], 4)
	if revision != wheaSupportedRevision {
		return wheaMalformed(fmt.Sprintf("unsupported WHEA record revision 0x%04x", revision))
	}
	if signatureEnd := base.ReadU32(header[:], 6); signatureEnd != wheaRecordSignatureEnd {
		return wheaMalformed(fmt.Sprintf("invalid WHEA ending signature 0x%08x", signatureEnd))
	}
	sectionCount := int(base.ReadU16(header[:], 10))
	severity := base.ReadU32(header[:], 12)
	length := int(base.ReadU32(header[:], 20))
	// sectionCount is at most 0xffff, so the table's end does not overflow.
	descriptorsEnd := wheaHeaderSize + sectionCount*wheaSectionDescriptorSize
	if length < descriptorsEnd {
		return wheaMalformed(fmt.Sprintf(
			"WHEA length %#x is smaller than the %#x-byte header and descriptor table", length, descriptorsEnd))
	}
	if length > wheaMaxRecordSize {
		return wheaMalformed(fmt.Sprintf(
			"WHEA length %#x exceeds the %#x-byte safety cap", length, wheaMaxRecordSize))
	}

	record := make([]byte, length)
	if err := memory.ReadVirtual(base.VirtAddr(address), record); err != nil {
		return wheaUnavailable(fmt.Sprintf("WHEA_ERROR_RECORD is only partially captured: %v", err))
	}
	sections := make([]WheaSection, 0, sectionCount)
	for index := range sectionCount {
		descriptor := wheaHeaderSize + index*wheaSectionDescriptorSize
		offset := int(base.ReadU32(record, descriptor))
		sectionLength := int(base.ReadU32(record, descriptor+4))
		sectionEnd := offset + sectionLength
		if offset < descriptorsEnd || sectionEnd > length {
			return wheaMalformed(fmt.Sprintf(
				"WHEA section %d range %#x..%#x is outside record bounds %#x..%#x",
				index, offset, sectionEnd, descriptorsEnd, length))
		}
		var guid [16]byte
		copy(guid[:], record[descriptor+16:descriptor+32])
		sectionType := dmp.FormatGUID(&guid, dmp.GuidBare)
		sections = append(sections, WheaSection{
			Offset:      uint32(offset),
			Length:      uint32(sectionLength),
			Severity:    base.ReadU32(record, descriptor+48),
			SectionType: sectionType,
			Kind:        wheaSectionKind(sectionType),
		})
	}
	return WheaRecordState{Decoded: &WheaRecord{
		Revision: revision,
		Severity: severity,
		Length:   uint32(length),
		Sections: sections,
	}}
}

func wheaMalformed(reason string) WheaRecordState {
	return wheaUnavailable("malformed WHEA_ERROR_RECORD: " + reason)
}

func wheaSectionKind(sectionType string) WheaSectionKind {
	switch sectionType {
	case "9876ccad-47b4-4bdb-b65e-16f193c4f3db":
		return WheaSectionProcessorGeneric
	case "a5bc1114-6f64-4ede-b863-3e83ed7c83b1":
		return WheaSectionMemory
	case "d995e954-bbc1-430f-ad91-b44dcb3c6f35":
		return WheaSectionPciExpress
	case "dc3ea0b0-a144-4797-b95b-53fa242b6e1d":
		return WheaSectionX64Processor
	}
	return WheaSectionUnknown
}

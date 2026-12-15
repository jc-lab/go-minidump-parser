package dmp

import (
	"fmt"
	"strings"

	"github.com/jc-lab/go-minidump-parser/base"
)

// The GUID formatting tagged.go needs, ported from ntoseye's
// src/nt/target/etw.rs (GuidStyle, format_guid), which this module does not
// otherwise port.

// GuidStyle is how FormatGUID writes a GUID.
type GuidStyle int

const (
	// GuidBraced is {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}, as ETW and WPP
	// name GUIDs.
	GuidBraced GuidStyle = iota
	// GuidBracedUpper is {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}, as WinDbg's
	// .enumtag does.
	GuidBracedUpper
	// GuidBare is xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx, as WHEA names
	// section types.
	GuidBare
	// GuidBareUpper is XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX, as SMBIOS tools
	// show UUIDs.
	GuidBareUpper
)

// FormatGUID is a GUID's in-memory bytes as text in style: the first three
// fields are little-endian, the last eight bytes are in order.
func FormatGUID(guid *[16]byte, style GuidStyle) string {
	braces := style == GuidBraced || style == GuidBracedUpper
	upper := style == GuidBracedUpper || style == GuidBareUpper
	d1 := base.ReadU32(guid[:], 0)
	d2 := base.ReadU16(guid[:], 4)
	d3 := base.ReadU16(guid[:], 6)
	var text strings.Builder
	text.Grow(38)
	if braces {
		text.WriteByte('{')
	}
	fmt.Fprintf(&text, "%08x-%04x-%04x", d1, d2, d3)
	for index, b := range guid[8:] {
		// -xxxx-xxxxxxxxxxxx: the clock sequence, then the node.
		if index == 0 || index == 2 {
			text.WriteByte('-')
		}
		fmt.Fprintf(&text, "%02x", b)
	}
	if braces {
		text.WriteByte('}')
	}
	if upper {
		return strings.ToUpper(text.String())
	}
	return text.String()
}

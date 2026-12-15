// Package pe reads PE images: headers, the debug directory and its CodeView
// record, and the exception directory. Ported from ntoseye's src/nt/pe.
package pe

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jc-lab/go-minidump-parser/base"
)

// MaxCodeViewBytes bounds a CodeView record: a GUID, an age, and a PDB path.
const MaxCodeViewBytes = 0x1000

// GUID is a Windows GUID in its in-memory (mixed-endian) layout.
type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// String is the canonical 8-4-4-4-12 form, uppercase.
func (g GUID) String() string {
	return fmt.Sprintf("%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1],
		g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}

// CodeViewFormat names a CodeView record's format.
type CodeViewFormat string

const (
	// CodeViewRSDS is PDB 7.0: a GUID, an age, and the PDB path.
	CodeViewRSDS CodeViewFormat = "RSDS"
	// CodeViewNB10 is PDB 2.0: a timestamp signature, an age, and the PDB path.
	CodeViewNB10 CodeViewFormat = "NB10"
)

// CodeView is a CodeView debug record (IMAGE_DEBUG_TYPE_CODEVIEW), which
// identifies the PDB that the image was built with: what a symbol server
// lookup needs.
type CodeView struct {
	Format CodeViewFormat
	// GUID is the PDB GUID, for RSDS.
	GUID GUID
	// Signature is the PDB timestamp signature, for NB10.
	Signature uint32
	Age       uint32
	// Path is the PDB path that the linker recorded.
	Path string
}

// GUIDText is the PDB GUID, for RSDS; "" for NB10.
func (c *CodeView) GUIDText() string {
	if c.Format != CodeViewRSDS {
		return ""
	}
	return c.GUID.String()
}

// PdbName is the file name of the recorded PDB path.
func (c *CodeView) PdbName() string {
	name := c.Path
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// SymbolServerKey is the directory name a symbol server (symstore layout)
// files the PDB under: <pdb>/<key>/<pdb>. For RSDS it is the GUID's 32 hex
// digits followed by the age in hex; for NB10, the signature in hex followed
// by the age in hex.
func (c *CodeView) SymbolServerKey() string {
	if c.Format == CodeViewRSDS {
		return strings.ReplaceAll(c.GUID.String(), "-", "") + fmt.Sprintf("%X", c.Age)
	}
	return fmt.Sprintf("%X%X", c.Signature, c.Age)
}

// codeViewJSON is the record's to_dict shape: ntoseye's `format`, `age`,
// `pdb`, and `guid` (RSDS) or `signature` (NB10), plus the symbol-server
// key a PDB lookup needs.
type codeViewJSON struct {
	Format    CodeViewFormat `json:"format"`
	GUID      *string        `json:"guid,omitempty"`
	Signature *uint32        `json:"signature,omitempty"`
	Age       uint32         `json:"age"`
	Pdb       string         `json:"pdb"`
	Key       string         `json:"symbol_server_key"`
}

func (c CodeView) MarshalJSON() ([]byte, error) {
	out := codeViewJSON{Format: c.Format, Age: c.Age, Pdb: c.Path, Key: c.SymbolServerKey()}
	if c.Format == CodeViewRSDS {
		guid := c.GUID.String()
		out.GUID = &guid
	} else {
		signature := c.Signature
		out.Signature = &signature
	}
	return json.Marshal(out)
}

// DecodeCodeView decodes an RSDS (PDB 7.0) or NB10 (PDB 2.0) CodeView
// record.
func DecodeCodeView(bytes []byte) (CodeView, error) {
	path := func(start int) string {
		if start > len(bytes) {
			return ""
		}
		return base.CStringLossy(bytes[start:])
	}
	if len(bytes) < 4 {
		return CodeView{}, base.DebugInfo("CodeView record is truncated")
	}
	magic := string(bytes[:4])
	switch {
	case magic == "RSDS" && len(bytes) >= 24:
		var guid GUID
		guid.Data1 = base.ReadU32(bytes, 4)
		guid.Data2 = base.ReadU16(bytes, 8)
		guid.Data3 = base.ReadU16(bytes, 10)
		copy(guid.Data4[:], bytes[12:20])
		return CodeView{Format: CodeViewRSDS, GUID: guid, Age: base.ReadU32(bytes, 20), Path: path(24)}, nil
	case magic == "NB10" && len(bytes) >= 16:
		return CodeView{Format: CodeViewNB10, Signature: base.ReadU32(bytes, 8), Age: base.ReadU32(bytes, 12), Path: path(16)}, nil
	}
	return CodeView{}, base.DebugInfo(fmt.Sprintf(
		"unrecognized or truncated CodeView record (magic %q, %d bytes)",
		strings.ToValidUTF8(magic, "\ufffd"), len(bytes)))
}

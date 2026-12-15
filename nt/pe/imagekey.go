package pe

import "fmt"

// ImageKey is the key a symbol store files an image under: its
// TimeDateStamp and SizeOfImage, in hex (server/<file>/<key>/<file>).
// Ported from ntoseye's image_key (src/nt/symbols/cache.rs): the image key
// is what a dump without the image's headers (a triage dump) still gives,
// and the image fetched by it holds the CodeView record naming its PDB.
func ImageKey(timeDateStamp, sizeOfImage uint32) string {
	return fmt.Sprintf("%08X%X", timeDateStamp, sizeOfImage)
}

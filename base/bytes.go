// Package base holds the helpers every layer shares: little-endian access to
// byte buffers, Windows time and status-code naming, address types, and the
// error kinds. Ported from ntoseye's src/base.
package base

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Little-endian integer access, C-string termination and UTF-16 text in byte
// buffers.
//
// Get* return ok=false when the field runs past the buffer and suit offsets
// taken from untrusted data. Read* and Write* index directly and panic when
// out of bounds: they serve fixed layouts (dump headers, register buffers)
// whose length the caller validated or sized up front, where an
// out-of-range field is a layout bug rather than bad input.

func span(bytes []byte, offset, n int) ([]byte, bool) {
	if offset < 0 || n < 0 {
		return nil, false
	}
	end := offset + n
	if end < offset || end > len(bytes) {
		return nil, false
	}
	return bytes[offset:end], true
}

// GetU16 reads a little-endian u16 at offset, or ok=false past the buffer.
func GetU16(bytes []byte, offset int) (uint16, bool) {
	b, ok := span(bytes, offset, 2)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint16(b), true
}

// GetU32 reads a little-endian u32 at offset, or ok=false past the buffer.
func GetU32(bytes []byte, offset int) (uint32, bool) {
	b, ok := span(bytes, offset, 4)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}

// GetU64 reads a little-endian u64 at offset, or ok=false past the buffer.
func GetU64(bytes []byte, offset int) (uint64, bool) {
	b, ok := span(bytes, offset, 8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b), true
}

// ReadU16 reads a little-endian u16 at offset; panics out of bounds.
func ReadU16(bytes []byte, offset int) uint16 {
	return binary.LittleEndian.Uint16(bytes[offset : offset+2])
}

// ReadU32 reads a little-endian u32 at offset; panics out of bounds.
func ReadU32(bytes []byte, offset int) uint32 {
	return binary.LittleEndian.Uint32(bytes[offset : offset+4])
}

// ReadU64 reads a little-endian u64 at offset; panics out of bounds.
func ReadU64(bytes []byte, offset int) uint64 {
	return binary.LittleEndian.Uint64(bytes[offset : offset+8])
}

// WriteU16 writes a little-endian u16 at offset; panics out of bounds.
func WriteU16(buf []byte, offset int, value uint16) {
	binary.LittleEndian.PutUint16(buf[offset:offset+2], value)
}

// WriteU32 writes a little-endian u32 at offset; panics out of bounds.
func WriteU32(buf []byte, offset int, value uint32) {
	binary.LittleEndian.PutUint32(buf[offset:offset+4], value)
}

// WriteU64 writes a little-endian u64 at offset; panics out of bounds.
func WriteU64(buf []byte, offset int, value uint64) {
	binary.LittleEndian.PutUint64(buf[offset:offset+8], value)
}

// BeforeNul returns the bytes before the first NUL; all of bytes when it
// holds none.
func BeforeNul(bytes []byte) []byte {
	for i, b := range bytes {
		if b == 0 {
			return bytes[:i]
		}
	}
	return bytes
}

// CStringLossy is BeforeNul decoded as UTF-8, replacing invalid sequences.
func CStringLossy(bytes []byte) string {
	return strings.ToValidUTF8(string(BeforeNul(bytes)), string(utf8.RuneError))
}

// Utf16leLossy decodes little-endian UTF-16 (WCHAR text), replacing unpaired
// surrogates. A trailing odd byte is not a code unit and is dropped.
func Utf16leLossy(bytes []byte) string {
	return string(utf16.Decode(utf16leUnits(bytes, false)))
}

// Utf16leNulTerminated is Utf16leLossy up to the first NUL unit, for a WCHAR
// buffer that holds a terminated string.
func Utf16leNulTerminated(bytes []byte) string {
	return string(utf16.Decode(utf16leUnits(bytes, true)))
}

func utf16leUnits(bytes []byte, stopAtNul bool) []uint16 {
	units := make([]uint16, 0, len(bytes)/2)
	for i := 0; i+1 < len(bytes); i += 2 {
		unit := binary.LittleEndian.Uint16(bytes[i:])
		if stopAtNul && unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return units
}

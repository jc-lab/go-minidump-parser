// Package mm holds memory-manager names. Ported from ntoseye's
// src/nt/target/mm/vprot.rs (the naming helpers only).
package mm

import (
	"fmt"
	"strings"
)

const (
	MEM_COMMIT  uint32 = 0x1000
	MEM_RESERVE uint32 = 0x2000
	MEM_FREE    uint32 = 0x1_0000
	MEM_PRIVATE uint32 = 0x2_0000
	MEM_MAPPED  uint32 = 0x4_0000
	MEM_IMAGE   uint32 = 0x100_0000
)

const (
	PAGE_NOACCESS          uint32 = 0x01
	PAGE_READONLY          uint32 = 0x02
	PAGE_READWRITE         uint32 = 0x04
	PAGE_WRITECOPY         uint32 = 0x08
	PAGE_EXECUTE           uint32 = 0x10
	PAGE_EXECUTE_READ      uint32 = 0x20
	PAGE_EXECUTE_READWRITE uint32 = 0x40
	PAGE_EXECUTE_WRITECOPY uint32 = 0x80
	PAGE_GUARD             uint32 = 0x100
	PAGE_NOCACHE           uint32 = 0x200
	PAGE_WRITECOMBINE      uint32 = 0x400
)

// PageProtection is NT's MmProtectToValue: the PAGE_* value of a 5-bit MM
// protection.
func PageProtection(mmProtection uint64) uint32 {
	access := [8]uint32{
		PAGE_NOACCESS, PAGE_READONLY, PAGE_EXECUTE, PAGE_EXECUTE_READ,
		PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
	}[mmProtection&7]
	if mmProtection&7 == 0 {
		return PAGE_NOACCESS
	}
	switch mmProtection & 0x18 {
	case 0:
		return access
	case 0x08:
		return access | PAGE_NOCACHE
	case 0x10:
		return access | PAGE_GUARD
	}
	return access | PAGE_WRITECOMBINE
}

// PageProtectionName is the PAGE_READWRITE | PAGE_GUARD-style name of a
// PAGE_* value; empty for 0.
func PageProtectionName(value uint32) string {
	var parts []string
	switch value & 0xff {
	case 0:
	case PAGE_NOACCESS:
		parts = append(parts, "PAGE_NOACCESS")
	case PAGE_READONLY:
		parts = append(parts, "PAGE_READONLY")
	case PAGE_READWRITE:
		parts = append(parts, "PAGE_READWRITE")
	case PAGE_WRITECOPY:
		parts = append(parts, "PAGE_WRITECOPY")
	case PAGE_EXECUTE:
		parts = append(parts, "PAGE_EXECUTE")
	case PAGE_EXECUTE_READ:
		parts = append(parts, "PAGE_EXECUTE_READ")
	case PAGE_EXECUTE_READWRITE:
		parts = append(parts, "PAGE_EXECUTE_READWRITE")
	case PAGE_EXECUTE_WRITECOPY:
		parts = append(parts, "PAGE_EXECUTE_WRITECOPY")
	default:
		return fmt.Sprintf("%#x", value)
	}
	for _, m := range []struct {
		bit  uint32
		name string
	}{{PAGE_GUARD, "PAGE_GUARD"}, {PAGE_NOCACHE, "PAGE_NOCACHE"}, {PAGE_WRITECOMBINE, "PAGE_WRITECOMBINE"}} {
		if value&m.bit != 0 {
			parts = append(parts, m.name)
		}
	}
	return strings.Join(parts, " | ")
}

// MemoryStateName is MEM_COMMIT, MEM_RESERVE, MEM_FREE, or "".
func MemoryStateName(state uint32) string {
	switch state {
	case MEM_COMMIT:
		return "MEM_COMMIT"
	case MEM_RESERVE:
		return "MEM_RESERVE"
	case MEM_FREE:
		return "MEM_FREE"
	}
	return ""
}

// MemoryTypeName is MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE, or "".
func MemoryTypeName(kind uint32) string {
	switch kind {
	case MEM_PRIVATE:
		return "MEM_PRIVATE"
	case MEM_MAPPED:
		return "MEM_MAPPED"
	case MEM_IMAGE:
		return "MEM_IMAGE"
	}
	return ""
}

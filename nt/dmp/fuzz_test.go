package dmp

import (
	"testing"

	"github.com/jc-lab/go-minidump-parser/base"
)

// Not a port: whatever the bytes, opening a dump and reading it fails
// cleanly rather than panicking.
func FuzzOpenBytes(f *testing.F) {
	f.Add(makeTriageDump([]TriageBlock{{Address: 0x1000, Size: 0x10}}, nil))
	f.Add(completeDump([][2]uint64{{1, 1}, {0, 0}}, 1, 1))
	f.Add(fullDump(1, 1, 1))
	f.Fuzz(func(t *testing.T, data []byte) {
		mem, err := OpenBytes(data)
		if err != nil {
			return
		}
		NewDmpBackend(mem.Info())
		ParseDrivers(data)
		var buf [16]byte
		_ = mem.ReadPhysical(0x1000, buf[:])
		_ = mem.ReadVirtual(base.VirtAddr(0xfffff800_00001000), buf[:])
	})
}

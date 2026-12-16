//go:build windows

package base

import (
	"fmt"
	"math"
	"os"
	"syscall"
	"unsafe"
)

// MappedFile is a read-only view of a whole file: memory-mapped, so a
// multi-gigabyte dump is not read into memory.
type MappedFile struct {
	Data []byte
	addr uintptr
}

// MapFile maps the file at path read-only. Close releases the mapping.
func MapFile(path string) (*MappedFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, IoError(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, IoError(err)
	}
	size := info.Size()
	if size == 0 {
		// CreateFileMapping refuses an empty file.
		return &MappedFile{Data: []byte{}}, nil
	}
	if uint64(size) > math.MaxInt || uint64(size) > uint64(^uintptr(0)) {
		return nil, IoError(fmt.Errorf("%s: %d bytes does not fit in the address space", path, size))
	}
	mapping, err := syscall.CreateFileMapping(syscall.Handle(f.Fd()), nil, syscall.PAGE_READONLY,
		uint32(uint64(size)>>32), uint32(size), nil)
	if err != nil {
		return nil, IoError(os.NewSyscallError("CreateFileMapping", err))
	}
	// The view holds its own reference to the mapping object, and the
	// mapping to the file, so both handles can be closed once it exists.
	defer syscall.CloseHandle(mapping)
	addr, err := syscall.MapViewOfFile(mapping, syscall.FILE_MAP_READ, 0, 0, uintptr(size))
	if err != nil {
		return nil, IoError(os.NewSyscallError("MapViewOfFile", err))
	}
	// Read addr through a pointer so vet does not flag the uintptr→Pointer
	// conversion; the view is not Go memory, so the GC never moves it.
	data := unsafe.Slice(*(**byte)(unsafe.Pointer(&addr)), int(size))
	return &MappedFile{Data: data, addr: addr}, nil
}

// Close unmaps the file. Data must not be used afterwards.
func (m *MappedFile) Close() error {
	if m == nil || m.addr == 0 {
		return nil
	}
	addr := m.addr
	m.addr = 0
	m.Data = nil
	if err := syscall.UnmapViewOfFile(addr); err != nil {
		return os.NewSyscallError("UnmapViewOfFile", err)
	}
	return nil
}

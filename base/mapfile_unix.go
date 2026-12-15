//go:build unix

package base

import (
	"os"
	"syscall"
)

// MappedFile is a read-only view of a whole file: memory-mapped where the
// platform allows, so a multi-gigabyte dump is not read into memory.
type MappedFile struct {
	Data   []byte
	mapped bool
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
	if info.Size() == 0 {
		return &MappedFile{Data: []byte{}}, nil
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(info.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, IoError(err)
	}
	return &MappedFile{Data: data, mapped: true}, nil
}

// Close unmaps the file. Data must not be used afterwards.
func (m *MappedFile) Close() error {
	if m == nil || !m.mapped {
		return nil
	}
	m.mapped = false
	data := m.Data
	m.Data = nil
	return syscall.Munmap(data)
}

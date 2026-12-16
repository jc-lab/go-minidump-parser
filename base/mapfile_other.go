//go:build !unix && !windows

package base

import "os"

// MappedFile is a read-only view of a whole file. On this platform the file
// is read into memory.
type MappedFile struct {
	Data []byte
}

// MapFile reads the file at path.
func MapFile(path string) (*MappedFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, IoError(err)
	}
	return &MappedFile{Data: data}, nil
}

// Close releases the data.
func (m *MappedFile) Close() error {
	if m != nil {
		m.Data = nil
	}
	return nil
}

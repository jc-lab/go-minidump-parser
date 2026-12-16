package base

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestMapFile(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"small", []byte("PAGEDU64")},
		{"pages", bytes.Repeat([]byte{0xAB, 0xCD, 0xEF}, 3*4096+17)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			m, err := MapFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(m.Data, tc.data) {
				t.Fatalf("mapped %d bytes, want %d matching bytes", len(m.Data), len(tc.data))
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			if len(m.Data) != 0 {
				t.Fatal("Data kept after Close")
			}
			if err := m.Close(); err != nil {
				t.Fatalf("second Close: %v", err)
			}
			// On Windows a live view keeps the file from being deleted.
			if err := os.Remove(path); err != nil {
				t.Fatalf("remove after Close: %v", err)
			}
		})
	}
}

func TestMapFileMissing(t *testing.T) {
	if _, err := MapFile(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("MapFile of a missing file succeeded")
	}
}

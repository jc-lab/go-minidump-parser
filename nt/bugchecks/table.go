package bugchecks

import (
	_ "embed"
	"fmt"
	"slices"
	"sync"

	"go.yaml.in/yaml/v3"
)

// bugchecksYAML is the bugcheck code table: name, one-line description, and
// the meaning of each of the four arguments, transcribed from the Windows
// driver docs. Generated from ntoseye's src/nt/bugchecks/table.rs by
// tools/gen_bugchecks.py.
//
//go:embed bugchecks.yaml
var bugchecksYAML []byte

// tableFile is the document bugchecks.yaml holds.
type tableFile struct {
	// Count is the number of descriptors the generator emitted.
	Count       int          `yaml:"count"`
	Descriptors []tableEntry `yaml:"descriptors"`
}

type tableEntry struct {
	Code               uint32 `yaml:"code"`
	BugcheckDescriptor `yaml:",inline"`
}

type bugcheckTable struct {
	file   tableFile
	byCode map[uint32]BugcheckDescriptor
}

var (
	tableOnce   sync.Once
	loadedTable *bugcheckTable
)

// table is the decoded bugchecks.yaml. The YAML is part of the binary, so a
// decode failure is a build defect: it panics.
func table() *bugcheckTable {
	tableOnce.Do(func() {
		t, err := decodeTable(bugchecksYAML)
		if err != nil {
			panic(fmt.Sprintf("bugchecks: embedded bugchecks.yaml: %v", err))
		}
		loadedTable = t
	})
	return loadedTable
}

func decodeTable(data []byte) (*bugcheckTable, error) {
	var file tableFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if file.Count != len(file.Descriptors) {
		return nil, fmt.Errorf("count is %d but %d descriptors are listed", file.Count, len(file.Descriptors))
	}
	byCode := make(map[uint32]BugcheckDescriptor, len(file.Descriptors))
	for _, entry := range file.Descriptors {
		if _, dup := byCode[entry.Code]; dup {
			return nil, fmt.Errorf("duplicate code %#010x", entry.Code)
		}
		byCode[entry.Code] = entry.BugcheckDescriptor
	}
	return &bugcheckTable{file: file, byCode: byCode}, nil
}

// LookupBugcheckDescriptor is the table's descriptor for code (ntoseye's
// bugcheck_descriptor). ok is false for a code the table does not know.
// The returned Description points to a copy, so changing it does not change
// the table.
func LookupBugcheckDescriptor(code uint32) (d BugcheckDescriptor, ok bool) {
	d, ok = table().byCode[code]
	if ok && d.Description != nil {
		description := *d.Description
		d.Description = &description
	}
	return d, ok
}

// BugcheckCodes are the codes the table knows, in ascending order.
func BugcheckCodes() []uint32 {
	entries := table().file.Descriptors
	codes := make([]uint32, len(entries))
	for i, entry := range entries {
		codes[i] = entry.Code
	}
	slices.Sort(codes)
	return codes
}

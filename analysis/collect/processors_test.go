package collect

import (
	"encoding/binary"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	"github.com/jc-lab/go-minidump-parser/backend/debuggerdata"
	"github.com/jc-lab/go-minidump-parser/base"
)

type sparseMemory map[uint64]byte

func (m sparseMemory) put(address uint64, data []byte) {
	for i, b := range data {
		m[address+uint64(i)] = b
	}
}

func (m sparseMemory) putU64(address, value uint64) {
	m.put(address, binary.LittleEndian.AppendUint64(nil, value))
}

func (m sparseMemory) ReadVirtual(address base.VirtAddr, buf []byte) error {
	for i := range buf {
		b, ok := m[uint64(address)+uint64(i)]
		if !ok {
			return base.BadVirtualAddress(uint64(address) + uint64(i))
		}
		buf[i] = b
	}
	return nil
}

func TestAmd64ProcessorContextsFollowThePrcbContextPointer(t *testing.T) {
	const block, prcb0, prcb1, ctx0 = 0xfffff800_00100000, 0xfffff800_00200000, 0xfffff800_00300000, 0xfffff800_00400000
	m := sparseMemory{}
	m.putU64(block, prcb0)
	m.putU64(block+8, prcb1)
	m.putU64(prcb0+0x18, ctx0)
	m.putU64(prcb1+0x18, 0) // a null Context pointer
	context := make([]byte, amd64.ContextSize)
	binary.LittleEndian.PutUint64(context[amd64.OffsetRip:], 0xfffff800_12345678)
	m.put(ctx0, context)
	kd := &debuggerdata.KdDebuggerData64{KiProcessorBlock: block, OffsetPrcbContext: 0x18}

	got := ReadProcessorContexts(m, arch.Amd64, kd, 3, nil)
	if got.Contexts[0] == nil || binary.LittleEndian.Uint64(got.Contexts[0][amd64.OffsetRip:]) != 0xfffff800_12345678 {
		t.Errorf("processor 0 context not read")
	}
	if got.Contexts[1] != nil || got.Contexts[2] != nil {
		t.Errorf("processors 1 and 2 should be unavailable")
	}
	if len(got.Warnings) != 2 {
		t.Errorf("warnings = %q", got.Warnings)
	}

	// The triage dump's own offset overrides the block's.
	m.putU64(prcb0+0x40, ctx0)
	override := uint16(0x40)
	kd.OffsetPrcbContext = 0x999
	got = ReadProcessorContexts(m, arch.Amd64, kd, 1, &override)
	if got.Contexts[0] == nil {
		t.Errorf("the overriding offset was not used: %q", got.Warnings)
	}
}

func TestArm64ProcessorContextsAreEmbeddedInThePrcb(t *testing.T) {
	const block, prcb0 = 0xffff8000_00100000, 0xffff8000_00200000
	m := sparseMemory{}
	m.putU64(block, prcb0)
	context := make([]byte, arm64.ContextSize)
	binary.LittleEndian.PutUint64(context[arm64.OffsetPc:], 0xffff8000_00abcdef)
	m.put(prcb0+0x80, context)
	kd := &debuggerdata.KdDebuggerData64{KiProcessorBlock: block, OffsetPrcbProcStateContext: 0x80}
	got := ReadProcessorContexts(m, arch.Arm64, kd, 1, nil)
	if got.Contexts[0] == nil || binary.LittleEndian.Uint64(got.Contexts[0][arm64.OffsetPc:]) != 0xffff8000_00abcdef {
		t.Errorf("ARM64 context not read: %q", got.Warnings)
	}
}

func TestMissingDebuggerDataFieldsAreWarnedNotGuessed(t *testing.T) {
	got := ReadProcessorContexts(sparseMemory{}, arch.Amd64, &debuggerdata.KdDebuggerData64{}, 2, nil)
	if len(got.Warnings) != 1 || got.Contexts[0] != nil {
		t.Errorf("got %+v", got)
	}
	got = ReadProcessorContexts(sparseMemory{}, arch.Amd64, &debuggerdata.KdDebuggerData64{KiProcessorBlock: 1}, 2, nil)
	if len(got.Warnings) != 1 {
		t.Errorf("got %+v", got)
	}
}

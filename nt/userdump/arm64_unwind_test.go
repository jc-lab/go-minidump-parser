package userdump_test

// The ARM64 stack walk over a user-mode minidump. Ported from ntoseye's
// src/nt/userdump/tests.rs (an_arm64_stack_unwinds_through_jit_code_and_recursion).
// It is an external test package because nt/unwind imports nt/userdump, so
// it lays its minidump out with a small builder of its own rather than the
// package's internal one.

import (
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// dumpBuilder is a minidump under construction, as userdump_test.go's
// builder lays one out: blobs after the header and a directory sized for
// every stream, and the streams that point at them last.
type dumpBuilder struct {
	data     []byte
	streams  [][3]uint32
	capacity int
}

func newDumpBuilder(capacity int) *dumpBuilder {
	return &dumpBuilder{data: make([]byte, 32+capacity*12), capacity: capacity}
}

func (b *dumpBuilder) blob(bytes []byte) uint32 {
	for len(b.data)%8 != 0 {
		b.data = append(b.data, 0)
	}
	rva := uint32(len(b.data))
	b.data = append(b.data, bytes...)
	return rva
}

func (b *dumpBuilder) stream(kind uint32, bytes []byte) {
	rva := b.blob(bytes)
	b.streams = append(b.streams, [3]uint32{kind, uint32(len(bytes)), rva})
}

func (b *dumpBuilder) systemInfo(architecture uint16, platform uint32) {
	info := make([]byte, 56)
	binary.LittleEndian.PutUint16(info[0:], architecture)
	info[6] = 4
	binary.LittleEndian.PutUint32(info[8:], 10)
	binary.LittleEndian.PutUint32(info[16:], 26100)
	binary.LittleEndian.PutUint32(info[20:], platform)
	b.stream(7, info)
}

func (b *dumpBuilder) finish(t *testing.T) []byte {
	t.Helper()
	if len(b.streams) > b.capacity {
		t.Fatalf("%d streams, capacity %d", len(b.streams), b.capacity)
	}
	header := b.data[:32]
	copy(header[0:4], "MDMP")
	binary.LittleEndian.PutUint32(header[4:], 0xa793)
	binary.LittleEndian.PutUint32(header[8:], uint32(b.capacity))
	binary.LittleEndian.PutUint32(header[12:], 32)
	for index, s := range b.streams {
		at := 32 + index*12
		binary.LittleEndian.PutUint32(b.data[at:], s[0])
		binary.LittleEndian.PutUint32(b.data[at+4:], s[1])
		binary.LittleEndian.PutUint32(b.data[at+8:], s[2])
	}
	return b.data
}

func le32s(values ...uint32) []byte {
	var out []byte
	for _, value := range values {
		out = binary.LittleEndian.AppendUint32(out, value)
	}
	return out
}

func le64s(values ...uint64) []byte {
	var out []byte
	for _, value := range values {
		out = binary.LittleEndian.AppendUint64(out, value)
	}
	return out
}

func joined(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

// A stack in ARM64 code no module holds, which a dynamic function table
// describes (`stp fp, lr, [sp, #-16]!; mov fp, sp`, packed): the walk
// unwinds by the table, and through a recursive call, whose frame returns to
// the same call site as the one before it, until the zero lr that ends the
// thread's stack.
func TestAnArm64StackUnwindsThroughJitCodeAndRecursion(t *testing.T) {
	const (
		tableBase uint64 = 0x7ff8_0000_0000
		stack     uint64 = 0x50_0000
		// The function at tableBase + 0x100 calls itself at +0x130.
		returnAddress = tableBase + 0x134
		arm64Arch     = 12
		win32NT       = 2
	)
	b := newDumpBuilder(3)
	b.systemInfo(arm64Arch, win32NT)
	// Three frame records: the stopped frame's, the recursive call's, and
	// the outermost one's, whose saved lr is zero.
	stackRva := b.blob(le64s(stack+0x10, returnAddress, stack+0x20, returnAddress, 0, 0))
	b.stream(5, joined(le32s(1), le64s(stack), le32s(0x30, stackRva)))
	b.stream(13, joined(le32s(24, 32, 0, 8, 1, 0), le64s(tableBase, tableBase+0x1_0000, tableBase), le32s(1, 0),
		// Packed (flag 1): 0x10 instructions, CR = 3 (fp and lr saved as a
		// pair, fp set), a 16-byte frame.
		le32s(0x100, 1|0x10<<2|3<<21|1<<23)))
	dump, err := userdump.FromBytes(b.finish(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dump.Close()
	info := dump.Info()
	walker := &unwind.Walker{
		Arch:    arch.Arm64,
		Memory:  dump,
		Modules: info.ModuleInfos(),
		Dynamic: info,
	}

	values := map[string]uint64{
		"pc": tableBase + 0x120,
		"sp": stack,
		"fp": stack,
		"lr": returnAddress,
	}
	trace := walker.StackTraceFromValues(values, 8)
	type frame struct {
		ip, sp uint64
		source unwind.FrameSource
	}
	var frames []frame
	for _, f := range trace.Frames {
		frames = append(frames, frame{f.Frame.IP, f.Frame.SP, f.Frame.Source})
	}
	want := []frame{
		{tableBase + 0x120, stack, unwind.SourceCurrent},
		{returnAddress, stack + 0x10, unwind.SourceUnwind},
		{returnAddress, stack + 0x20, unwind.SourceUnwind},
	}
	if !reflect.DeepEqual(frames, want) {
		t.Errorf("frames = %#v\nwant     %#v", frames, want)
	}
}

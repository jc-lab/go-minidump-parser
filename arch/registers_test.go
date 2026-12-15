package arch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/jc-lab/go-minidump-parser/base"
)

// packed is a map of (name, size) registers packed back to back, as a
// transport lays out its register buffer.
func packed(registers ...RegisterInfo) *RegisterMap {
	offset := 0
	out := make([]RegisterInfo, len(registers))
	for i, r := range registers {
		out[i] = RegisterInfo{Name: r.Name, Offset: offset, Size: r.Size}
		offset += r.Size
	}
	return NewRegisterMap(out)
}

func reg(name string, size int) RegisterInfo { return RegisterInfo{Name: name, Size: size} }

// isError reports whether err is the base error of kind sentinel naming
// name.
func isError(err, sentinel error, name string) bool {
	var e *base.Error
	return errors.Is(err, sentinel) && errors.As(err, &e) && (name == "" || e.Msg == name)
}

func TestWritesGeneralInstructionAndFlagsRegistersWithoutSpilling(t *testing.T) {
	m := packed(reg("rax", 8), reg("rip", 8), reg("eflags", 4), reg("cs", 2))
	regs := bytes.Repeat([]byte{0xa5}, 22)

	for _, w := range []struct {
		name  string
		value uint64
	}{{"rax", 1}, {"rip", 0xffff_f800_1234_5678}, {"eflags", 0x202}} {
		if err := m.WriteU64(w.name, regs, w.value); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []struct {
		name string
		want uint64
	}{{"rax", 1}, {"rip", 0xffff_f800_1234_5678}, {"eflags", 0x202}} {
		if got, err := m.ReadU64(r.name, regs); err != nil || got != r.want {
			t.Fatalf("%s = %#x, %v", r.name, got, err)
		}
	}
	if !bytes.Equal(regs[20:22], []byte{0xa5, 0xa5}) {
		t.Fatalf("spilled into cs: %x", regs[20:22])
	}
	if err := m.WriteU64("readonly_or_unknown", regs, 0); !isError(err, base.ErrRegisterNotFound, "readonly_or_unknown") {
		t.Fatalf("unknown register: %v", err)
	}
}

func TestReadU128RejectsA256BitRegister(t *testing.T) {
	m := packed(reg("ymm0", 32))

	if _, err := m.ReadU128("ymm0", bytes.Repeat([]byte{0x5a}, 32)); !isError(err, base.ErrRegisterTooWide, "ymm0") {
		t.Fatalf("ymm0: %v", err)
	}
}

// A 128-bit register never reaches the 64-bit views truncated: they see its
// halves, and the whole is only available at full width.
func TestVectorRegistersSplitIntoHalvesForScalarViews(t *testing.T) {
	m := packed(reg("x0", 8), reg("v0", 16))
	v0 := U128{Lo: 0x8899_aabb_ccdd_eeff, Hi: 0x0011_2233_4455_6677}
	regs := binary.LittleEndian.AppendUint64(nil, 7)
	regs = binary.LittleEndian.AppendUint64(regs, v0.Lo)
	regs = binary.LittleEndian.AppendUint64(regs, v0.Hi)

	scalars := m.ToMap(regs)
	if scalars["x0"] != 7 || scalars["v0l"] != 0x8899_aabb_ccdd_eeff || scalars["v0h"] != 0x0011_2233_4455_6677 {
		t.Fatalf("scalars %v", scalars)
	}
	if _, ok := scalars["v0"]; ok {
		t.Fatal("v0 appears truncated among the scalars")
	}
	if got := m.WideValues(regs); !slices.Equal(got, []WideValue{{"v0", v0}}) {
		t.Fatalf("wide values %v", got)
	}
	if _, err := m.ReadU64("v0", regs); !isError(err, base.ErrRegisterTooWide, "v0") {
		t.Fatalf("v0 as u64: %v", err)
	}

	if err := m.WriteU64("v0h", regs, 0xdead_beef); err != nil {
		t.Fatal(err)
	}
	if got, err := m.ReadU128("v0", regs); err != nil || got != (U128{Lo: 0x8899_aabb_ccdd_eeff, Hi: 0xdead_beef}) {
		t.Fatalf("v0 = %+v, %v", got, err)
	}
	if err := m.WriteU64("v0", regs, 0); !isError(err, base.ErrRegisterTooWide, "") {
		t.Fatalf("v0 write: %v", err)
	}
}

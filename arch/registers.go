package arch

import (
	"github.com/jc-lab/go-minidump-parser/arch/amd64"
	"github.com/jc-lab/go-minidump-parser/arch/arm64"
	"github.com/jc-lab/go-minidump-parser/base"
)

// RegisterInfo is one register of a byte-buffer register file.
type RegisterInfo struct {
	Name   string
	Offset int
	Size   int
}

// RegisterMap names the registers of a register buffer. Ported from
// ntoseye's src/arch/registers.rs (the read side).
type RegisterMap struct {
	byName  map[string]RegisterInfo
	ordered []RegisterInfo
}

var (
	amd64Map = newMap(convertAmd64(amd64.Registers()))
	arm64Map = newMap(convertArm64(arm64.Registers()))
)

func convertAmd64(regs []amd64.Register) []RegisterInfo {
	out := make([]RegisterInfo, len(regs))
	for i, r := range regs {
		out[i] = RegisterInfo{r.Name, r.Offset, r.Size}
	}
	return out
}

func convertArm64(regs []arm64.Register) []RegisterInfo {
	out := make([]RegisterInfo, len(regs))
	for i, r := range regs {
		out[i] = RegisterInfo{r.Name, r.Offset, r.Size}
	}
	return out
}

// NewRegisterMap is a map of the given registers, with each 128-bit
// register's 64-bit halves named {name}l / {name}h unless already defined.
func NewRegisterMap(registers []RegisterInfo) *RegisterMap { return newMap(registers) }

func newMap(registers []RegisterInfo) *RegisterMap {
	m := &RegisterMap{byName: make(map[string]RegisterInfo, len(registers))}
	for _, r := range registers {
		m.byName[r.Name] = r
		m.ordered = append(m.ordered, r)
	}
	for _, r := range m.ordered {
		if r.Size != 16 {
			continue
		}
		for _, half := range []RegisterInfo{{r.Name + "l", r.Offset, 8}, {r.Name + "h", r.Offset + 8, 8}} {
			if _, ok := m.byName[half.Name]; !ok {
				m.byName[half.Name] = half
			}
		}
	}
	return m
}

// Info is the register name, when the map has it.
func (m *RegisterMap) Info(name string) (RegisterInfo, bool) {
	info, ok := m.byName[name]
	return info, ok
}

// Registers lists the map's registers in order.
func (m *RegisterMap) Registers() []RegisterInfo { return m.ordered }

// ReadU64 reads the register name (at most 64 bits) from data,
// zero-extended.
func (m *RegisterMap) ReadU64(name string, data []byte) (uint64, error) {
	info, ok := m.byName[name]
	if !ok {
		return 0, base.RegisterNotFound(name)
	}
	if info.Size > 8 {
		return 0, base.RegisterTooWide(name)
	}
	if info.Offset+info.Size > len(data) {
		return 0, base.ErrBufferNotEnough
	}
	var buf [8]byte
	copy(buf[:], data[info.Offset:info.Offset+info.Size])
	return base.ReadU64(buf[:], 0), nil
}

// WriteU64 writes value to the register name in data, truncated to its
// size.
func (m *RegisterMap) WriteU64(name string, data []byte, value uint64) error {
	info, ok := m.byName[name]
	if !ok {
		return base.RegisterNotFound(name)
	}
	if info.Size > 8 {
		return base.RegisterTooWide(name)
	}
	if info.Offset+info.Size > len(data) {
		return base.ErrBufferNotEnough
	}
	var buf [8]byte
	base.WriteU64(buf[:], 0, value)
	copy(data[info.Offset:info.Offset+info.Size], buf[:info.Size])
	return nil
}

// ToMap reads every register that fits data: scalars by name, 128-bit
// registers as their l/h halves.
func (m *RegisterMap) ToMap(data []byte) map[string]uint64 {
	values := make(map[string]uint64, len(m.ordered))
	insert := func(name string, offset, size int) {
		if offset+size <= len(data) {
			var buf [8]byte
			copy(buf[:], data[offset:offset+size])
			values[name] = base.ReadU64(buf[:], 0)
		}
	}
	for _, r := range m.ordered {
		switch {
		case r.Size <= 8:
			insert(r.Name, r.Offset, r.Size)
		case r.Size == 16:
			insert(r.Name+"l", r.Offset, 8)
			insert(r.Name+"h", r.Offset+8, 8)
		}
	}
	return values
}

// U128 is a register value of up to 128 bits as its 64-bit halves.
type U128 struct {
	Lo, Hi uint64
}

// ReadU128 reads a register whose representation is at most 128 bits.
// Smaller registers are zero-extended in the same little-endian order as
// ReadU64. This is used for the AMD64 XMM/FltSave and ARM64 V registers.
func (m *RegisterMap) ReadU128(name string, data []byte) (U128, error) {
	info, ok := m.byName[name]
	if !ok {
		return U128{}, base.RegisterNotFound(name)
	}
	if info.Size > 16 {
		return U128{}, base.RegisterTooWide(info.Name)
	}
	if info.Offset+info.Size > len(data) {
		return U128{}, base.ErrBufferNotEnough
	}
	var buf [16]byte
	copy(buf[:], data[info.Offset:info.Offset+info.Size])
	return U128{Lo: base.ReadU64(buf[:], 0), Hi: base.ReadU64(buf[:], 8)}, nil
}

// WideValue is a register wider than 64 bits and its full value.
type WideValue struct {
	Name  string
	Value U128
}

// WideValues are the registers wider than 64 bits (up to 128) at full
// width, in map order; ToMap gives them only as their halves.
func (m *RegisterMap) WideValues(data []byte) []WideValue {
	var out []WideValue
	for _, r := range m.ordered {
		if r.Size < 9 || r.Size > 16 {
			continue
		}
		if value, err := m.ReadU128(r.Name, data); err == nil {
			out = append(out, WideValue{r.Name, value})
		}
	}
	return out
}

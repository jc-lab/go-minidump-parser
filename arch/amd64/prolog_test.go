package amd64

import (
	"bytes"
	"reflect"
	"testing"
)

func checkProlog(t *testing.T, name string, code []byte, offset int, want *PrologFrame) {
	t.Helper()
	got, ok := AnalyzeProlog(code, offset)
	switch {
	case want == nil && ok:
		t.Errorf("%s: AnalyzeProlog = %+v, want undecided", name, got)
	case want != nil && !ok:
		t.Errorf("%s: AnalyzeProlog undecided, want %+v", name, *want)
	case want != nil && !reflect.DeepEqual(got, *want):
		t.Errorf("%s: AnalyzeProlog = %+v, want %+v", name, got, *want)
	}
}

func checkPrologSize(t *testing.T, name string, code []byte, offset int, want uint32) {
	t.Helper()
	got, ok := AnalyzeProlog(code, offset)
	if !ok || got.Size != want {
		t.Errorf("%s: AnalyzeProlog = %+v, %v; want size %#x", name, got, ok, want)
	}
}

// push rbx; push rdi; sub rsp, 0x28, then the body: anywhere in the body
// the frame is 0x38 bytes, rdi at +0x28 and rbx at +0x30 (a push in the body
// is no prolog); mid-prolog it is what ran so far.
func TestAPrologGivesItsFrameAtEachPoint(t *testing.T) {
	code := []byte{0x53, 0x57, 0x48, 0x83, 0xec, 0x28, 0x48, 0x31, 0xc0, 0x50}
	body := &PrologFrame{Size: 0x38, Saved: []SavedRegister{{3, 0x30}, {7, 0x28}}}
	checkProlog(t, "at 6", code, 6, body)
	checkProlog(t, "at 10", code, 10, body)
	checkProlog(t, "at 1", code, 1, &PrologFrame{Size: 8, Saved: []SavedRegister{{3, 0}}})
	checkPrologSize(t, "no prolog", []byte{0x48, 0x31, 0xc0}, 3, 0)
}

func TestAFramePointerPrologAndRPushesAreFollowed(t *testing.T) {
	code := []byte{0x55, 0x48, 0x8b, 0xec, 0x41, 0x56, 0x48, 0x81, 0xec, 0, 1, 0, 0}
	checkProlog(t, "frame pointer", code, len(code),
		&PrologFrame{Size: 0x110, Saved: []SavedRegister{{5, 0x108}, {14, 0x100}}})
}

// A shrink-wrapped function returns early before its frame: past a branch
// that skips to the end, or over a ret to its frame, the prolog follows. A
// branch that may reach the frame by another path leaves the frame
// undecided.
func TestAPrologAfterAnEarlyReturnIsFollowed(t *testing.T) {
	code := []byte{
		0x48, 0x85, 0xc9, // test rcx, rcx
		0x74, 0x10, // je out (0x15)
		0x40, 0x53, // push rbx
		0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
		0xe8, 0, 0, 0, 0, // call
	}
	frame := &PrologFrame{Size: 0x28, Saved: []SavedRegister{{3, 0x20}}}
	checkProlog(t, "je out", code, len(code), frame)
	code[4] = 0x06 // je to the call
	checkProlog(t, "je to the call", code, len(code), nil)
	code = []byte{
		0x48, 0x3b, 0x0d, 0, 0, 0, 0, // cmp rcx, [rip]
		0x75, 0x01, // jne over the ret
		0xc3,                   // ret
		0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
		0xe8, 0, 0, 0, 0, // call
	}
	checkPrologSize(t, "over a ret", code, len(code), 0x28)
}

// Argument homes of every width, stored through a copy of RSP or RSP
// itself, are part of the prolog.
func TestStoresOfNarrowRegistersStayInTheProlog(t *testing.T) {
	code := []byte{
		0x48, 0x8b, 0xc4, // mov rax, rsp
		0x44, 0x89, 0x40, 0x18, // mov [rax+0x18], r8d
		0x66, 0x89, 0x50, 0x10, // mov [rax+0x10], dx
		0x88, 0x48, 0x08, // mov [rax+8], cl
		0x66, 0x44, 0x89, 0x4c, 0x24, 0x20, // mov [rsp+0x20], r9w
		0x55,                   // push rbp
		0x57,                   // push rdi
		0x48, 0x83, 0xec, 0x30, // sub rsp, 0x30
		0x33, 0xc0, // xor eax, eax
	}
	checkProlog(t, "argument homes", code, len(code),
		&PrologFrame{Size: 0x40, Saved: []SavedRegister{{5, 0x38}, {7, 0x30}}})
}

// A frame larger than a page is allocated by a stack probe: mov eax, size;
// call __chkstk; sub rsp, rax. In the probe, the frame is what the pushes
// made.
func TestAStackProbeAllocatesItsSize(t *testing.T) {
	code := []byte{
		0x40, 0x53, // push rbx
		0xb8, 0x40, 0x18, 0, 0, // mov eax, 0x1840
		0xe8, 0, 0, 0, 0, // call __chkstk
		0x48, 0x2b, 0xe0, // sub rsp, rax
		0x33, 0xf6, // xor esi, esi
	}
	checkPrologSize(t, "past the probe", code, len(code), 0x1848)
	checkPrologSize(t, "in the probe", code, 12, 8)
}

func TestPushfqInAPrologAllocatesASlot(t *testing.T) {
	code := []byte{
		0x9c,                                     // pushfq
		0x65, 0x48, 0x8b, 0x0c, 0x25, 0, 0, 0, 0, // mov rcx, gs:[0]
	}
	checkProlog(t, "pushfq", code, len(code), &PrologFrame{Size: 8, Saved: []SavedRegister{}})
}

// Code that moves RSP to another stack leaves no frame the prolog
// describes; an epilog's move of RSP, before its pops, does not.
func TestABodyThatSwitchesStacksLeavesItsFrameUndecided(t *testing.T) {
	switchStacks := []byte{
		0x48, 0x8b, 0xc4, // mov rax, rsp
		0x48, 0x25, 0x00, 0xf0, 0xff, 0xff, // and rax, -0x1000
		0x48, 0x05, 0xc0, 0x0f, 0, 0, // add rax, 0xfc0
		0x48, 0x8b, 0xe0, // mov rsp, rax
		0xe8, 0, 0, 0, 0, // call
	}
	checkProlog(t, "stack switch", switchStacks, len(switchStacks), nil)
	earlyReturn := []byte{
		0x57,                   // push rdi
		0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
		0x85, 0xc9, // test ecx, ecx
		0x75, 0x0a, // jne over the epilog
		0x4c, 0x8d, 0x5c, 0x24, 0x20, // lea r11, [rsp+0x20]
		0x49, 0x8b, 0xe3, // mov rsp, r11
		0x5f,             // pop rdi
		0xc3,             // ret
		0xe8, 0, 0, 0, 0, // call
	}
	checkProlog(t, "early return", earlyReturn, len(earlyReturn),
		&PrologFrame{Size: 0x28, Saved: []SavedRegister{{7, 0x20}}})
}

// startsIn is the function starts in pieces laid end to end from RVA 0.
func startsIn(pieces ...[]byte) []uint32 {
	code := bytes.Join(pieces, nil)
	return FunctionStarts(code, [][2]uint32{{0, uint32(len(code))}})
}

func repeat(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

// A decoded call's target starts a function, and so does code at a 4-byte
// boundary after two or more int3s; an e8 byte inside another instruction is
// no call.
func TestCallTargetsAndCodeAfterPaddingAreFunctionStarts(t *testing.T) {
	starts := startsIn(
		repeat(0xcc, 4),
		[]byte{0x48, 0xb9, 0xe8, 0x10, 0, 0, 0, 0, 0, 0}, // mov rcx, 0x10e8
		[]byte{0xc3},
		repeat(0xcc, 5),
		[]byte{0xe8, 0x07, 0, 0, 0}, // call 0x20
		[]byte{0xc3},
		repeat(0xcc, 6),
		[]byte{0xc3},
		repeat(0xcc, 3),
	)
	if want := []uint32{0x04, 0x14, 0x20}; !reflect.DeepEqual(starts, want) {
		t.Errorf("starts = %#x, want %#x", starts, want)
	}
}

// int3s inside a function start no function: a lone one after a call that
// does not return, the bytes of an immediate, and the padding that aligns a
// switch's cases after its jmp rcx. Padding after a tail call through a
// register (rex.w jmp rax) does.
func TestInt3sInsideAFunctionStartNone(t *testing.T) {
	xors := []byte{0x31, 0xc0, 0x31, 0xc0, 0x31, 0xc0, 0x31, 0xc0, 0x31, 0xc0}
	body := []byte{0x31, 0xc0, 0xc3}                // xor eax, eax; ret
	callTo0 := []byte{0xe8, 0xf1, 0xff, 0xff, 0xff} // at 0xa
	if got := startsIn(xors, callTo0, []byte{0xcc}, body); !reflect.DeepEqual(got, []uint32{0}) {
		t.Errorf("lone int3: starts = %#x, want [0]", got)
	}
	movRax := []byte{0x48, 0xb8, 0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc}
	if got := startsIn(xors[:6], movRax, body); len(got) != 0 {
		t.Errorf("immediate: starts = %#x, want none", got)
	}
	jmpRcx := []byte{0xff, 0xe1}
	if got := startsIn(xors, jmpRcx, repeat(0xcc, 4), body); len(got) != 0 {
		t.Errorf("switch padding: starts = %#x, want none", got)
	}
	jmpRax := []byte{0x48, 0xff, 0xe0}
	nop := []byte{0x90}
	if got := startsIn(xors[:8], nop, jmpRax, repeat(0xcc, 4), body); !reflect.DeepEqual(got, []uint32{0x10}) {
		t.Errorf("tail call padding: starts = %#x, want [0x10]", got)
	}
}

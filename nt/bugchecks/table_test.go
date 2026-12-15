package bugchecks

import (
	"errors"
	"slices"
	"testing"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
)

// generatedCount is the descriptor count tools/gen_bugchecks.py reported
// for ntoseye's table.rs (379 match arms).
const generatedCount = 379

func TestEmbeddedTableLoads(t *testing.T) {
	tbl := table()
	if tbl.file.Count != generatedCount || len(tbl.file.Descriptors) != generatedCount || len(tbl.byCode) != generatedCount {
		t.Fatalf("count %d, %d listed, %d distinct; want %d", tbl.file.Count, len(tbl.file.Descriptors), len(tbl.byCode), generatedCount)
	}
	codes := BugcheckCodes()
	if len(codes) != generatedCount || !slices.IsSorted(codes) {
		t.Fatalf("BugcheckCodes: %d codes, sorted=%v", len(codes), slices.IsSorted(codes))
	}
	for _, entry := range tbl.file.Descriptors {
		if entry.Name == "" {
			t.Errorf("%#x has no name", entry.Code)
		}
	}
}

func str(s string) *string { return &s }

// The expected values are copied from ntoseye's src/nt/bugchecks/table.rs.
func TestKnownDescriptorsMatchTable(t *testing.T) {
	cases := []struct {
		code uint32
		want BugcheckDescriptor
	}{
		{0x0000000a, BugcheckDescriptor{
			Name:        "IRQL_NOT_LESS_OR_EQUAL",
			Description: str("This bug check indicates that Microsoft Windows or a kernel-mode driver accessed paged memory at an invalid address while at a raised interrupt request level (IRQL). The cause is typically a bad pointer or a pageability problem."),
			Arguments: [4]string{
				"virtual memory address that could not be accessed",
				"IRQL at time of the fault",
				"operation: bit 0 clear = read, bit 0 set = write, bit 3 set = execute",
				"instruction pointer at time of the fault",
			},
		}},
		{0x00000050, BugcheckDescriptor{
			Name:        "PAGE_FAULT_IN_NONPAGED_AREA",
			Description: str("Invalid system memory was referenced. This cannot be protected by try-except. Typically the address is just plain bad or it is pointing at freed memory."),
			Arguments: [4]string{
				"memory address referenced",
				"access type (0 = read; 1 = write; 2 = execute; some builds report 0x10 for execute)",
				"address that referenced memory, if known",
				"page-fault subtype on newer Windows; reserved on older versions",
			},
		}},
		{0x0000009f, BugcheckDescriptor{
			Name:        "DRIVER_POWER_STATE_FAILURE",
			Description: str("A driver has failed to complete a power IRP within a specific time."),
			Arguments: [4]string{
				"power-state violation type",
				"meaning depends on parameter 1",
				"meaning depends on parameter 1",
				"meaning depends on parameter 1",
			},
		}},
		{0x000000d1, BugcheckDescriptor{
			Name:        "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
			Description: str("An attempt was made to access a pageable (or completely invalid) address at an interrupt request level (IRQL) that is too high. This is usually caused by drivers using improper addresses. If kernel debugger is available get stack backtrace."),
			Arguments: [4]string{
				"memory referenced",
				"IRQL",
				"value 0 = read operation, 1 = write operation, 2 or 8 = execute operation",
				"address which referenced memory",
			},
		}},
		{0x00000139, BugcheckDescriptor{
			Name:        "KERNEL_SECURITY_CHECK_FAILURE",
			Description: str("This bug check indicates that the kernel has detected the corruption of a critical data structure."),
			Arguments: [4]string{
				"the type of corruption. For more information, see the following table",
				"address of the trap frame for the exception that caused the bug check",
				"address of the exception record for the exception that caused the bug check",
				"reserved",
			},
		}},
		// description: None, arguments all empty.
		{0x00000002, BugcheckDescriptor{Name: "DEVICE_QUEUE_NOT_BUSY", Arguments: GenericBugcheckArgs}},
		// Escaped quotes in an argument.
		{0x100000ea, BugcheckDescriptor{
			Name:        "THREAD_STUCK_IN_DEVICE_DRIVER_M",
			Description: str("This indicates that a thread in a device driver is endlessly spinning."),
			Arguments: [4]string{
				"a pointer to the stuck thread object",
				"a pointer to the DEFERRED_WATCHDOG object",
				"a pointer to the offending driver name",
				"in the kernel debugger: The number of times the \"intercepted\" bug check 0xEA was hit On the blue screen: 1",
			},
		}},
		// The largest code.
		{0xdeaddead, BugcheckDescriptor{
			Name:        "MANUALLY_INITIATED_CRASH1",
			Description: str("This indicates that a manually initiated crash occurred."),
			Arguments:   [4]string{"reserved", "reserved", "reserved", "reserved"},
		}},
	}
	for _, c := range cases {
		got, ok := LookupBugcheckDescriptor(c.code)
		if !ok {
			t.Errorf("%#x: not found", c.code)
			continue
		}
		if got.Name != c.want.Name || got.Arguments != c.want.Arguments ||
			(got.Description == nil) != (c.want.Description == nil) ||
			(got.Description != nil && *got.Description != *c.want.Description) {
			t.Errorf("%#x: got %+v (description %v), want %+v", c.code, got, deref2(got.Description), c.want)
		}
		if BugcheckName(c.code) != c.want.Name {
			t.Errorf("BugcheckName(%#x) = %q", c.code, BugcheckName(c.code))
		}
	}
}

func deref2(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestUnknownCode(t *testing.T) {
	if _, ok := LookupBugcheckDescriptor(0xdead); ok {
		t.Error("0xdead should be unknown")
	}
	if BugcheckName(0xdead) != UnknownBugcheckName {
		t.Error(BugcheckName(0xdead))
	}
	if BugcheckArgumentDescriptions(info(0xdead, [4]uint64{})) != GenericBugcheckArgs {
		t.Error("unknown code should have generic args")
	}
}

func TestLookupReturnsACopy(t *testing.T) {
	d, _ := LookupBugcheckDescriptor(0x0a)
	*d.Description = "changed"
	d.Arguments[0] = "changed"
	again, _ := LookupBugcheckDescriptor(0x0a)
	if *again.Description == "changed" || again.Arguments[0] == "changed" {
		t.Error("lookup leaked the table")
	}
}

func TestDecodeTable(t *testing.T) {
	// The generator's escapes for text outside printable ASCII.
	tbl, err := decodeTable([]byte("count: 1\ndescriptors:\n  - code: 0xC000021A\n    name: \"A\\\"\\\\\"\n    description: \"\\u0009\\u00E9\\U0001F600\"\n    arguments: [\"\", \"\", \"\", \"x\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	d := tbl.byCode[0xc000021a]
	if d.Name != `A"\` || d.Description == nil || *d.Description != "\té\U0001F600" || d.Arguments[3] != "x" {
		t.Errorf("%q %q %q", d.Name, deref2(d.Description), d.Arguments)
	}

	if _, err := decodeTable([]byte("count: 2\ndescriptors:\n  - code: 0x1\n    name: \"A\"\n    description: null\n    arguments: [\"\", \"\", \"\", \"\"]\n")); err == nil {
		t.Error("count mismatch accepted")
	}
	if _, err := decodeTable([]byte("count: 1\ndescriptors:\n  - code: 0x1\n    name: \"A\"\n    description: null\n    arguments: [\"\", \"\"]\n")); err == nil {
		t.Error("two arguments accepted")
	}
}

func TestDescribeBugcheck(t *testing.T) {
	driver := "foo.sys"
	a := DescribeBugcheck(&BugcheckInfo{Code: 0x9f, Parameters: [4]uint64{4, 120, 0xffff_8000_0000_1000, 0}, Driver: &driver})
	if a.Name != "DRIVER_POWER_STATE_FAILURE" || a.CodeHex() != "0x0000009f" || a.Driver == nil || *a.Driver != driver {
		t.Fatalf("%+v", a)
	}
	if len(a.Args) != 4 || a.Args[1].Value != 120 || a.Args[1].Description != "timeout in seconds" {
		t.Errorf("%+v", a.Args)
	}
	if a.Fault != nil || a.Source != nil || a.TrapFrames == nil || len(a.TrapFrames) != 0 {
		t.Errorf("%+v", a)
	}
}

func TestVerifierViolation(t *testing.T) {
	if v, ok := VerifierViolation(0xc4, 0xf6); !ok || v != "a kernel handle was referenced as a user-mode handle" {
		t.Error(v, ok)
	}
	if _, ok := VerifierViolation(0xc4, 0x1); ok {
		t.Error("unknown subcode")
	}
}

func TestPureHelpers(t *testing.T) {
	if PlausibleBugcheckCode(0) || PlausibleBugcheckCode(1<<32) || !PlausibleBugcheckCode(0xffff_ffff) {
		t.Error("PlausibleBugcheckCode")
	}
	for _, a := range arch.All {
		if !LooksLikeKernelPointer(a, 0xffff_8000_0000_0000) || LooksLikeKernelPointer(a, 0x7fff_ffff_ffff) {
			t.Error(a)
		}
	}
	for in, want := range map[string]string{
		`\SystemRoot\system32\drivers\foo.sys`: "foo.sys",
		"/usr/lib/a.so":                        "a.so",
		"nt":                                   "nt",
		`dir\`:                                 "",
	} {
		if got := ModuleFilename(in); got != want {
			t.Errorf("ModuleFilename(%q) = %q", in, got)
		}
	}
}

type fakeMemory struct {
	base uint64
	data []byte
}

func (m fakeMemory) ReadVirtual(address base.VirtAddr, buf []byte) error {
	off := uint64(address) - m.base
	if uint64(address) < m.base || off+uint64(len(buf)) > uint64(len(m.data)) {
		return base.BadVirtualAddress(uint64(address))
	}
	copy(buf, m.data[off:])
	return nil
}

func TestReadBugcheckData(t *testing.T) {
	data := make([]byte, 8*BugcheckDataSlots)
	for i := range BugcheckDataSlots {
		base.WriteU64(data, i*8, uint64(0x10+i))
	}
	mem := fakeMemory{base: 0xffff_f800_0000_0000, data: data}
	got, err := ReadBugcheckData(mem, arch.Amd64, 0xffff_f800_0000_0000)
	if err != nil || got != [BugcheckDataSlots]uint64{0x10, 0x11, 0x12, 0x13, 0x14} {
		t.Fatal(got, err)
	}
	if _, err := ReadBugcheckData(mem, arch.Amd64, 0xffff_f800_0000_0008); !errors.Is(err, base.ErrBadVirtualAddress) {
		t.Fatal(err)
	}
}

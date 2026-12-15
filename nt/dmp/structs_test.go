package dmp

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// TestLayoutMatchesRust checks every field offset and the size against the
// values Rust's offset_of!/size_of report for ntoseye's #[repr(C)]
// definitions in src/nt/dmp/structs.rs (printed by compiling those
// definitions with rustc), and that encoding/binary sees no hidden padding.
// It also covers structs.rs's const size assertions.
func TestLayoutMatchesRust(t *testing.T) {
	cases := []struct {
		structure, field string
		got, want        uintptr
	}{
		{"ExceptionRecord64", "size", unsafe.Sizeof(ExceptionRecord64{}), 0x98},
		{"ExceptionRecord64", "binary.Size", uintptr(binary.Size(ExceptionRecord64{})), 0x98},
		{"ExceptionRecord64", "exception_code", unsafe.Offsetof(ExceptionRecord64{}.ExceptionCode), 0x0},
		{"ExceptionRecord64", "exception_flags", unsafe.Offsetof(ExceptionRecord64{}.ExceptionFlags), 0x4},
		{"ExceptionRecord64", "exception_record", unsafe.Offsetof(ExceptionRecord64{}.ExceptionRecord), 0x8},
		{"ExceptionRecord64", "exception_address", unsafe.Offsetof(ExceptionRecord64{}.ExceptionAddress), 0x10},
		{"ExceptionRecord64", "number_parameters", unsafe.Offsetof(ExceptionRecord64{}.NumberParameters), 0x18},
		{"ExceptionRecord64", "exception_information", unsafe.Offsetof(ExceptionRecord64{}.ExceptionInformation), 0x20},
		{"Header64", "size", unsafe.Sizeof(Header64{}), 0x2000},
		{"Header64", "binary.Size", uintptr(binary.Size(Header64{})), 0x2000},
		{"Header64", "signature", unsafe.Offsetof(Header64{}.Signature), 0x0},
		{"Header64", "valid_dump", unsafe.Offsetof(Header64{}.ValidDump), 0x4},
		{"Header64", "major_version", unsafe.Offsetof(Header64{}.MajorVersion), 0x8},
		{"Header64", "minor_version", unsafe.Offsetof(Header64{}.MinorVersion), 0xc},
		{"Header64", "directory_table_base", unsafe.Offsetof(Header64{}.DirectoryTableBase), 0x10},
		{"Header64", "pfn_database", unsafe.Offsetof(Header64{}.PfnDatabase), 0x18},
		{"Header64", "ps_loaded_module_list", unsafe.Offsetof(Header64{}.PsLoadedModuleList), 0x20},
		{"Header64", "ps_active_process_head", unsafe.Offsetof(Header64{}.PsActiveProcessHead), 0x28},
		{"Header64", "machine_image_type", unsafe.Offsetof(Header64{}.MachineImageType), 0x30},
		{"Header64", "number_processors", unsafe.Offsetof(Header64{}.NumberProcessors), 0x34},
		{"Header64", "bug_check_code", unsafe.Offsetof(Header64{}.BugCheckCode), 0x38},
		{"Header64", "bug_check_code_parameters", unsafe.Offsetof(Header64{}.BugCheckCodeParameters), 0x40},
		{"Header64", "version_user", unsafe.Offsetof(Header64{}.VersionUser), 0x60},
		{"Header64", "kd_debugger_data_block", unsafe.Offsetof(Header64{}.KdDebuggerDataBlock), 0x80},
		{"Header64", "physical_memory_block_buffer", unsafe.Offsetof(Header64{}.PhysicalMemoryBlockBuffer), 0x88},
		{"Header64", "context_record_buffer", unsafe.Offsetof(Header64{}.ContextRecordBuffer), 0x348},
		{"Header64", "exception", unsafe.Offsetof(Header64{}.Exception), 0xf00},
		{"Header64", "dump_type", unsafe.Offsetof(Header64{}.DumpType), 0xf98},
		{"Header64", "required_dump_space", unsafe.Offsetof(Header64{}.RequiredDumpSpace), 0xfa0},
		{"Header64", "system_time", unsafe.Offsetof(Header64{}.SystemTime), 0xfa8},
		{"Header64", "comment", unsafe.Offsetof(Header64{}.Comment), 0xfb0},
		{"Header64", "system_up_time", unsafe.Offsetof(Header64{}.SystemUpTime), 0x1030},
		{"Header64", "minidump_fields", unsafe.Offsetof(Header64{}.MinidumpFields), 0x1038},
		{"Header64", "secondary_data_state", unsafe.Offsetof(Header64{}.SecondaryDataState), 0x103c},
		{"Header64", "product_type", unsafe.Offsetof(Header64{}.ProductType), 0x1040},
		{"Header64", "suite_mask", unsafe.Offsetof(Header64{}.SuiteMask), 0x1044},
		{"Header64", "writer_status", unsafe.Offsetof(Header64{}.WriterStatus), 0x1048},
		{"Header64", "kd_secondary_version", unsafe.Offsetof(Header64{}.KdSecondaryVersion), 0x104d},
		{"Header64", "attributes", unsafe.Offsetof(Header64{}.Attributes), 0x1050},
		{"Header64", "boot_id", unsafe.Offsetof(Header64{}.BootId), 0x1054},
		{"BmpHeader64", "size", unsafe.Sizeof(BmpHeader64{}), 0x38},
		{"BmpHeader64", "binary.Size", uintptr(binary.Size(BmpHeader64{})), 0x38},
		{"BmpHeader64", "signature", unsafe.Offsetof(BmpHeader64{}.Signature), 0x0},
		{"BmpHeader64", "valid_dump", unsafe.Offsetof(BmpHeader64{}.ValidDump), 0x4},
		{"BmpHeader64", "first_page", unsafe.Offsetof(BmpHeader64{}.FirstPage), 0x20},
		{"BmpHeader64", "total_present_pages", unsafe.Offsetof(BmpHeader64{}.TotalPresentPages), 0x28},
		{"BmpHeader64", "pages", unsafe.Offsetof(BmpHeader64{}.Pages), 0x30},
		{"PhysmemRun", "size", unsafe.Sizeof(PhysmemRun{}), 0x10},
		{"PhysmemRun", "binary.Size", uintptr(binary.Size(PhysmemRun{})), 0x10},
		{"PhysmemRun", "base_page", unsafe.Offsetof(PhysmemRun{}.BasePage), 0x0},
		{"PhysmemRun", "page_count", unsafe.Offsetof(PhysmemRun{}.PageCount), 0x8},
		{"PhysmemDesc", "size", unsafe.Sizeof(PhysmemDesc{}), 0x10},
		{"PhysmemDesc", "binary.Size", uintptr(binary.Size(PhysmemDesc{})), 0x10},
		{"PhysmemDesc", "number_of_runs", unsafe.Offsetof(PhysmemDesc{}.NumberOfRuns), 0x0},
		{"PhysmemDesc", "number_of_pages", unsafe.Offsetof(PhysmemDesc{}.NumberOfPages), 0x8},
		{"RdmpHeader64", "size", unsafe.Sizeof(RdmpHeader64{}), 0x20},
		{"RdmpHeader64", "binary.Size", uintptr(binary.Size(RdmpHeader64{})), 0x20},
		{"RdmpHeader64", "marker", unsafe.Offsetof(RdmpHeader64{}.Marker), 0x0},
		{"RdmpHeader64", "signature", unsafe.Offsetof(RdmpHeader64{}.Signature), 0x4},
		{"RdmpHeader64", "valid_dump", unsafe.Offsetof(RdmpHeader64{}.ValidDump), 0x8},
		{"RdmpHeader64", "metadata_size", unsafe.Offsetof(RdmpHeader64{}.MetadataSize), 0x10},
		{"RdmpHeader64", "first_page_offset", unsafe.Offsetof(RdmpHeader64{}.FirstPageOffset), 0x18},
		{"KernelRdmpHeader64", "size", unsafe.Sizeof(KernelRdmpHeader64{}), 0x30},
		{"KernelRdmpHeader64", "binary.Size", uintptr(binary.Size(KernelRdmpHeader64{})), 0x30},
		{"KernelRdmpHeader64", "hdr", unsafe.Offsetof(KernelRdmpHeader64{}.Hdr), 0x0},
		{"FullRdmpHeader64", "size", unsafe.Sizeof(FullRdmpHeader64{}), 0x30},
		{"FullRdmpHeader64", "binary.Size", uintptr(binary.Size(FullRdmpHeader64{})), 0x30},
		{"FullRdmpHeader64", "hdr", unsafe.Offsetof(FullRdmpHeader64{}.Hdr), 0x0},
		{"FullRdmpHeader64", "number_of_ranges", unsafe.Offsetof(FullRdmpHeader64{}.NumberOfRanges), 0x20},
		{"FullRdmpHeader64", "total_number_of_pages", unsafe.Offsetof(FullRdmpHeader64{}.TotalNumberOfPages), 0x28},
		{"PfnRange", "size", unsafe.Sizeof(PfnRange{}), 0x10},
		{"PfnRange", "binary.Size", uintptr(binary.Size(PfnRange{})), 0x10},
		{"PfnRange", "page_file_number", unsafe.Offsetof(PfnRange{}.PageFileNumber), 0x0},
		{"PfnRange", "number_of_pages", unsafe.Offsetof(PfnRange{}.NumberOfPages), 0x8},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s.%s = %#x, want %#x", c.structure, c.field, c.got, c.want)
		}
	}
}

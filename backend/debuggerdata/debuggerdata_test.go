package debuggerdata

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"github.com/jc-lab/go-minidump-parser/base"
)

// TestLayoutMatchesRust checks every field offset and the size against the
// values Rust's offset_of!/size_of report for ntoseye's #[repr(C)]
// definitions (printed by compiling those definitions with rustc), and that
// encoding/binary sees no hidden padding.
func TestLayoutMatchesRust(t *testing.T) {
	cases := []struct {
		structure, field string
		got, want        uintptr
	}{
		{"ListEntry64", "size", unsafe.Sizeof(ListEntry64{}), 0x10},
		{"ListEntry64", "binary.Size", uintptr(binary.Size(ListEntry64{})), 0x10},
		{"ListEntry64", "flink", unsafe.Offsetof(ListEntry64{}.Flink), 0x0},
		{"ListEntry64", "blink", unsafe.Offsetof(ListEntry64{}.Blink), 0x8},
		{"DbgKdDebugDataHeader64", "size", unsafe.Sizeof(DbgKdDebugDataHeader64{}), 0x18},
		{"DbgKdDebugDataHeader64", "binary.Size", uintptr(binary.Size(DbgKdDebugDataHeader64{})), 0x18},
		{"DbgKdDebugDataHeader64", "list", unsafe.Offsetof(DbgKdDebugDataHeader64{}.List), 0x0},
		{"DbgKdDebugDataHeader64", "owner_tag", unsafe.Offsetof(DbgKdDebugDataHeader64{}.OwnerTag), 0x10},
		{"DbgKdDebugDataHeader64", "size", unsafe.Offsetof(DbgKdDebugDataHeader64{}.Size), 0x14},
		{"KdDebuggerData64", "size", unsafe.Sizeof(KdDebuggerData64{}), 0x340},
		{"KdDebuggerData64", "binary.Size", uintptr(binary.Size(KdDebuggerData64{})), 0x340},
		{"KdDebuggerData64", "header", unsafe.Offsetof(KdDebuggerData64{}.Header), 0x0},
		{"KdDebuggerData64", "kern_base", unsafe.Offsetof(KdDebuggerData64{}.KernBase), 0x18},
		{"KdDebuggerData64", "breakpoint_with_status", unsafe.Offsetof(KdDebuggerData64{}.BreakpointWithStatus), 0x20},
		{"KdDebuggerData64", "saved_context", unsafe.Offsetof(KdDebuggerData64{}.SavedContext), 0x28},
		{"KdDebuggerData64", "th_callback_stack", unsafe.Offsetof(KdDebuggerData64{}.ThCallbackStack), 0x30},
		{"KdDebuggerData64", "next_callback", unsafe.Offsetof(KdDebuggerData64{}.NextCallback), 0x32},
		{"KdDebuggerData64", "frame_pointer", unsafe.Offsetof(KdDebuggerData64{}.FramePointer), 0x34},
		{"KdDebuggerData64", "pae_enabled", unsafe.Offsetof(KdDebuggerData64{}.PaeEnabled), 0x36},
		{"KdDebuggerData64", "ki_call_user_mode", unsafe.Offsetof(KdDebuggerData64{}.KiCallUserMode), 0x38},
		{"KdDebuggerData64", "ke_user_callback_dispatcher", unsafe.Offsetof(KdDebuggerData64{}.KeUserCallbackDispatcher), 0x40},
		{"KdDebuggerData64", "ps_loaded_module_list", unsafe.Offsetof(KdDebuggerData64{}.PsLoadedModuleList), 0x48},
		{"KdDebuggerData64", "ps_active_process_head", unsafe.Offsetof(KdDebuggerData64{}.PsActiveProcessHead), 0x50},
		{"KdDebuggerData64", "psp_cid_table", unsafe.Offsetof(KdDebuggerData64{}.PspCidTable), 0x58},
		{"KdDebuggerData64", "exp_system_resources_list", unsafe.Offsetof(KdDebuggerData64{}.ExpSystemResourcesList), 0x60},
		{"KdDebuggerData64", "exp_paged_pool_descriptor", unsafe.Offsetof(KdDebuggerData64{}.ExpPagedPoolDescriptor), 0x68},
		{"KdDebuggerData64", "exp_number_of_paged_pools", unsafe.Offsetof(KdDebuggerData64{}.ExpNumberOfPagedPools), 0x70},
		{"KdDebuggerData64", "ke_time_increment", unsafe.Offsetof(KdDebuggerData64{}.KeTimeIncrement), 0x78},
		{"KdDebuggerData64", "ke_bug_check_callback_list_head", unsafe.Offsetof(KdDebuggerData64{}.KeBugCheckCallbackListHead), 0x80},
		{"KdDebuggerData64", "ki_bugcheck_data", unsafe.Offsetof(KdDebuggerData64{}.KiBugcheckData), 0x88},
		{"KdDebuggerData64", "iop_error_log_list_head", unsafe.Offsetof(KdDebuggerData64{}.IopErrorLogListHead), 0x90},
		{"KdDebuggerData64", "obp_root_directory_object", unsafe.Offsetof(KdDebuggerData64{}.ObpRootDirectoryObject), 0x98},
		{"KdDebuggerData64", "obp_type_object_type", unsafe.Offsetof(KdDebuggerData64{}.ObpTypeObjectType), 0xa0},
		{"KdDebuggerData64", "mm_system_cache_start", unsafe.Offsetof(KdDebuggerData64{}.MmSystemCacheStart), 0xa8},
		{"KdDebuggerData64", "mm_system_cache_end", unsafe.Offsetof(KdDebuggerData64{}.MmSystemCacheEnd), 0xb0},
		{"KdDebuggerData64", "mm_system_cache_ws", unsafe.Offsetof(KdDebuggerData64{}.MmSystemCacheWs), 0xb8},
		{"KdDebuggerData64", "mm_pfn_database", unsafe.Offsetof(KdDebuggerData64{}.MmPfnDatabase), 0xc0},
		{"KdDebuggerData64", "mm_system_ptes_start", unsafe.Offsetof(KdDebuggerData64{}.MmSystemPtesStart), 0xc8},
		{"KdDebuggerData64", "mm_system_ptes_end", unsafe.Offsetof(KdDebuggerData64{}.MmSystemPtesEnd), 0xd0},
		{"KdDebuggerData64", "mm_subsection_base", unsafe.Offsetof(KdDebuggerData64{}.MmSubsectionBase), 0xd8},
		{"KdDebuggerData64", "mm_number_of_paging_files", unsafe.Offsetof(KdDebuggerData64{}.MmNumberOfPagingFiles), 0xe0},
		{"KdDebuggerData64", "mm_lowest_physical_page", unsafe.Offsetof(KdDebuggerData64{}.MmLowestPhysicalPage), 0xe8},
		{"KdDebuggerData64", "mm_highest_physical_page", unsafe.Offsetof(KdDebuggerData64{}.MmHighestPhysicalPage), 0xf0},
		{"KdDebuggerData64", "mm_number_of_physical_pages", unsafe.Offsetof(KdDebuggerData64{}.MmNumberOfPhysicalPages), 0xf8},
		{"KdDebuggerData64", "mm_maximum_non_paged_pool_in_bytes", unsafe.Offsetof(KdDebuggerData64{}.MmMaximumNonPagedPoolInBytes), 0x100},
		{"KdDebuggerData64", "mm_non_paged_system_start", unsafe.Offsetof(KdDebuggerData64{}.MmNonPagedSystemStart), 0x108},
		{"KdDebuggerData64", "mm_non_paged_pool_start", unsafe.Offsetof(KdDebuggerData64{}.MmNonPagedPoolStart), 0x110},
		{"KdDebuggerData64", "mm_non_paged_pool_end", unsafe.Offsetof(KdDebuggerData64{}.MmNonPagedPoolEnd), 0x118},
		{"KdDebuggerData64", "mm_paged_pool_start", unsafe.Offsetof(KdDebuggerData64{}.MmPagedPoolStart), 0x120},
		{"KdDebuggerData64", "mm_paged_pool_end", unsafe.Offsetof(KdDebuggerData64{}.MmPagedPoolEnd), 0x128},
		{"KdDebuggerData64", "mm_paged_pool_information", unsafe.Offsetof(KdDebuggerData64{}.MmPagedPoolInformation), 0x130},
		{"KdDebuggerData64", "mm_page_size", unsafe.Offsetof(KdDebuggerData64{}.MmPageSize), 0x138},
		{"KdDebuggerData64", "mm_size_of_paged_pool_in_bytes", unsafe.Offsetof(KdDebuggerData64{}.MmSizeOfPagedPoolInBytes), 0x140},
		{"KdDebuggerData64", "mm_total_commit_limit", unsafe.Offsetof(KdDebuggerData64{}.MmTotalCommitLimit), 0x148},
		{"KdDebuggerData64", "mm_total_committed_pages", unsafe.Offsetof(KdDebuggerData64{}.MmTotalCommittedPages), 0x150},
		{"KdDebuggerData64", "mm_shared_commit", unsafe.Offsetof(KdDebuggerData64{}.MmSharedCommit), 0x158},
		{"KdDebuggerData64", "mm_driver_commit", unsafe.Offsetof(KdDebuggerData64{}.MmDriverCommit), 0x160},
		{"KdDebuggerData64", "mm_process_commit", unsafe.Offsetof(KdDebuggerData64{}.MmProcessCommit), 0x168},
		{"KdDebuggerData64", "mm_paged_pool_commit", unsafe.Offsetof(KdDebuggerData64{}.MmPagedPoolCommit), 0x170},
		{"KdDebuggerData64", "mm_extended_commit", unsafe.Offsetof(KdDebuggerData64{}.MmExtendedCommit), 0x178},
		{"KdDebuggerData64", "mm_zeroed_page_list_head", unsafe.Offsetof(KdDebuggerData64{}.MmZeroedPageListHead), 0x180},
		{"KdDebuggerData64", "mm_free_page_list_head", unsafe.Offsetof(KdDebuggerData64{}.MmFreePageListHead), 0x188},
		{"KdDebuggerData64", "mm_standby_page_list_head", unsafe.Offsetof(KdDebuggerData64{}.MmStandbyPageListHead), 0x190},
		{"KdDebuggerData64", "mm_modified_page_list_head", unsafe.Offsetof(KdDebuggerData64{}.MmModifiedPageListHead), 0x198},
		{"KdDebuggerData64", "mm_modified_no_write_page_list_head", unsafe.Offsetof(KdDebuggerData64{}.MmModifiedNoWritePageListHead), 0x1a0},
		{"KdDebuggerData64", "mm_available_pages", unsafe.Offsetof(KdDebuggerData64{}.MmAvailablePages), 0x1a8},
		{"KdDebuggerData64", "mm_resident_available_pages", unsafe.Offsetof(KdDebuggerData64{}.MmResidentAvailablePages), 0x1b0},
		{"KdDebuggerData64", "pool_track_table", unsafe.Offsetof(KdDebuggerData64{}.PoolTrackTable), 0x1b8},
		{"KdDebuggerData64", "non_paged_pool_descriptor", unsafe.Offsetof(KdDebuggerData64{}.NonPagedPoolDescriptor), 0x1c0},
		{"KdDebuggerData64", "mm_highest_user_address", unsafe.Offsetof(KdDebuggerData64{}.MmHighestUserAddress), 0x1c8},
		{"KdDebuggerData64", "mm_system_range_start", unsafe.Offsetof(KdDebuggerData64{}.MmSystemRangeStart), 0x1d0},
		{"KdDebuggerData64", "mm_user_probe_address", unsafe.Offsetof(KdDebuggerData64{}.MmUserProbeAddress), 0x1d8},
		{"KdDebuggerData64", "kd_print_circular_buffer", unsafe.Offsetof(KdDebuggerData64{}.KdPrintCircularBuffer), 0x1e0},
		{"KdDebuggerData64", "kd_print_circular_buffer_end", unsafe.Offsetof(KdDebuggerData64{}.KdPrintCircularBufferEnd), 0x1e8},
		{"KdDebuggerData64", "kd_print_write_pointer", unsafe.Offsetof(KdDebuggerData64{}.KdPrintWritePointer), 0x1f0},
		{"KdDebuggerData64", "kd_print_rollover_count", unsafe.Offsetof(KdDebuggerData64{}.KdPrintRolloverCount), 0x1f8},
		{"KdDebuggerData64", "mm_loaded_user_image_list", unsafe.Offsetof(KdDebuggerData64{}.MmLoadedUserImageList), 0x200},
		{"KdDebuggerData64", "nt_build_lab", unsafe.Offsetof(KdDebuggerData64{}.NtBuildLab), 0x208},
		{"KdDebuggerData64", "ki_normal_system_call", unsafe.Offsetof(KdDebuggerData64{}.KiNormalSystemCall), 0x210},
		{"KdDebuggerData64", "ki_processor_block", unsafe.Offsetof(KdDebuggerData64{}.KiProcessorBlock), 0x218},
		{"KdDebuggerData64", "mm_unloaded_drivers", unsafe.Offsetof(KdDebuggerData64{}.MmUnloadedDrivers), 0x220},
		{"KdDebuggerData64", "mm_last_unloaded_driver", unsafe.Offsetof(KdDebuggerData64{}.MmLastUnloadedDriver), 0x228},
		{"KdDebuggerData64", "mm_triage_action_taken", unsafe.Offsetof(KdDebuggerData64{}.MmTriageActionTaken), 0x230},
		{"KdDebuggerData64", "mm_special_pool_tag", unsafe.Offsetof(KdDebuggerData64{}.MmSpecialPoolTag), 0x238},
		{"KdDebuggerData64", "kernel_verifier", unsafe.Offsetof(KdDebuggerData64{}.KernelVerifier), 0x240},
		{"KdDebuggerData64", "mm_verifier_data", unsafe.Offsetof(KdDebuggerData64{}.MmVerifierData), 0x248},
		{"KdDebuggerData64", "mm_allocated_non_paged_pool", unsafe.Offsetof(KdDebuggerData64{}.MmAllocatedNonPagedPool), 0x250},
		{"KdDebuggerData64", "mm_peak_commitment", unsafe.Offsetof(KdDebuggerData64{}.MmPeakCommitment), 0x258},
		{"KdDebuggerData64", "mm_total_commit_limit_maximum", unsafe.Offsetof(KdDebuggerData64{}.MmTotalCommitLimitMaximum), 0x260},
		{"KdDebuggerData64", "cm_nt_csd_version", unsafe.Offsetof(KdDebuggerData64{}.CmNtCsdVersion), 0x268},
		{"KdDebuggerData64", "mm_physical_memory_block", unsafe.Offsetof(KdDebuggerData64{}.MmPhysicalMemoryBlock), 0x270},
		{"KdDebuggerData64", "mm_session_base", unsafe.Offsetof(KdDebuggerData64{}.MmSessionBase), 0x278},
		{"KdDebuggerData64", "mm_session_size", unsafe.Offsetof(KdDebuggerData64{}.MmSessionSize), 0x280},
		{"KdDebuggerData64", "mm_system_parent_table_page", unsafe.Offsetof(KdDebuggerData64{}.MmSystemParentTablePage), 0x288},
		{"KdDebuggerData64", "mm_virtual_translation_base", unsafe.Offsetof(KdDebuggerData64{}.MmVirtualTranslationBase), 0x290},
		{"KdDebuggerData64", "offset_kthread_next_processor", unsafe.Offsetof(KdDebuggerData64{}.OffsetKthreadNextProcessor), 0x298},
		{"KdDebuggerData64", "offset_kthread_teb", unsafe.Offsetof(KdDebuggerData64{}.OffsetKthreadTeb), 0x29a},
		{"KdDebuggerData64", "offset_kthread_kernel_stack", unsafe.Offsetof(KdDebuggerData64{}.OffsetKthreadKernelStack), 0x29c},
		{"KdDebuggerData64", "offset_kthread_initial_stack", unsafe.Offsetof(KdDebuggerData64{}.OffsetKthreadInitialStack), 0x29e},
		{"KdDebuggerData64", "offset_kthread_apc_process", unsafe.Offsetof(KdDebuggerData64{}.OffsetKthreadApcProcess), 0x2a0},
		{"KdDebuggerData64", "offset_kthread_state", unsafe.Offsetof(KdDebuggerData64{}.OffsetKthreadState), 0x2a2},
		{"KdDebuggerData64", "offset_kthread_b_store", unsafe.Offsetof(KdDebuggerData64{}.OffsetKthreadBStore), 0x2a4},
		{"KdDebuggerData64", "offset_kthread_b_store_limit", unsafe.Offsetof(KdDebuggerData64{}.OffsetKthreadBStoreLimit), 0x2a6},
		{"KdDebuggerData64", "size_eprocess", unsafe.Offsetof(KdDebuggerData64{}.SizeEprocess), 0x2a8},
		{"KdDebuggerData64", "offset_eprocess_peb", unsafe.Offsetof(KdDebuggerData64{}.OffsetEprocessPeb), 0x2aa},
		{"KdDebuggerData64", "offset_eprocess_parent_cid", unsafe.Offsetof(KdDebuggerData64{}.OffsetEprocessParentCid), 0x2ac},
		{"KdDebuggerData64", "offset_eprocess_directory_table_base", unsafe.Offsetof(KdDebuggerData64{}.OffsetEprocessDirectoryTableBase), 0x2ae},
		{"KdDebuggerData64", "size_prcb", unsafe.Offsetof(KdDebuggerData64{}.SizePrcb), 0x2b0},
		{"KdDebuggerData64", "offset_prcb_dpc_routine", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbDpcRoutine), 0x2b2},
		{"KdDebuggerData64", "offset_prcb_current_thread", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbCurrentThread), 0x2b4},
		{"KdDebuggerData64", "offset_prcb_mhz", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbMhz), 0x2b6},
		{"KdDebuggerData64", "offset_prcb_cpu_type", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbCpuType), 0x2b8},
		{"KdDebuggerData64", "offset_prcb_vendor_string", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbVendorString), 0x2ba},
		{"KdDebuggerData64", "offset_prcb_proc_state_context", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbProcStateContext), 0x2bc},
		{"KdDebuggerData64", "offset_prcb_number", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbNumber), 0x2be},
		{"KdDebuggerData64", "size_ethread", unsafe.Offsetof(KdDebuggerData64{}.SizeEthread), 0x2c0},
		{"KdDebuggerData64", "kd_print_circular_buffer_ptr", unsafe.Offsetof(KdDebuggerData64{}.KdPrintCircularBufferPtr), 0x2c8},
		{"KdDebuggerData64", "kd_print_buffer_size", unsafe.Offsetof(KdDebuggerData64{}.KdPrintBufferSize), 0x2d0},
		{"KdDebuggerData64", "ke_loader_block", unsafe.Offsetof(KdDebuggerData64{}.KeLoaderBlock), 0x2d8},
		{"KdDebuggerData64", "size_pcr", unsafe.Offsetof(KdDebuggerData64{}.SizePcr), 0x2e0},
		{"KdDebuggerData64", "offset_pcr_self_pcr", unsafe.Offsetof(KdDebuggerData64{}.OffsetPcrSelfPcr), 0x2e2},
		{"KdDebuggerData64", "offset_pcr_current_prcb", unsafe.Offsetof(KdDebuggerData64{}.OffsetPcrCurrentPrcb), 0x2e4},
		{"KdDebuggerData64", "offset_pcr_contained_prcb", unsafe.Offsetof(KdDebuggerData64{}.OffsetPcrContainedPrcb), 0x2e6},
		{"KdDebuggerData64", "offset_pcr_initial_b_store", unsafe.Offsetof(KdDebuggerData64{}.OffsetPcrInitialBStore), 0x2e8},
		{"KdDebuggerData64", "offset_pcr_b_store_limit", unsafe.Offsetof(KdDebuggerData64{}.OffsetPcrBStoreLimit), 0x2ea},
		{"KdDebuggerData64", "offset_pcr_initial_stack", unsafe.Offsetof(KdDebuggerData64{}.OffsetPcrInitialStack), 0x2ec},
		{"KdDebuggerData64", "offset_pcr_stack_limit", unsafe.Offsetof(KdDebuggerData64{}.OffsetPcrStackLimit), 0x2ee},
		{"KdDebuggerData64", "offset_prcb_pcr_page", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbPcrPage), 0x2f0},
		{"KdDebuggerData64", "offset_prcb_proc_state_special_reg", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbProcStateSpecialReg), 0x2f2},
		{"KdDebuggerData64", "gdt_r0_code", unsafe.Offsetof(KdDebuggerData64{}.GdtR0Code), 0x2f4},
		{"KdDebuggerData64", "gdt_r0_data", unsafe.Offsetof(KdDebuggerData64{}.GdtR0Data), 0x2f6},
		{"KdDebuggerData64", "gdt_r0_pcr", unsafe.Offsetof(KdDebuggerData64{}.GdtR0Pcr), 0x2f8},
		{"KdDebuggerData64", "gdt_r3_code", unsafe.Offsetof(KdDebuggerData64{}.GdtR3Code), 0x2fa},
		{"KdDebuggerData64", "gdt_r3_data", unsafe.Offsetof(KdDebuggerData64{}.GdtR3Data), 0x2fc},
		{"KdDebuggerData64", "gdt_r3_teb", unsafe.Offsetof(KdDebuggerData64{}.GdtR3Teb), 0x2fe},
		{"KdDebuggerData64", "gdt_ldt", unsafe.Offsetof(KdDebuggerData64{}.GdtLdt), 0x300},
		{"KdDebuggerData64", "gdt_tss", unsafe.Offsetof(KdDebuggerData64{}.GdtTss), 0x302},
		{"KdDebuggerData64", "gdt64_r3_cm_code", unsafe.Offsetof(KdDebuggerData64{}.Gdt64R3CmCode), 0x304},
		{"KdDebuggerData64", "gdt64_r3_cm_teb", unsafe.Offsetof(KdDebuggerData64{}.Gdt64R3CmTeb), 0x306},
		{"KdDebuggerData64", "iop_num_triage_dump_data_blocks", unsafe.Offsetof(KdDebuggerData64{}.IopNumTriageDumpDataBlocks), 0x308},
		{"KdDebuggerData64", "iop_triage_dump_data_blocks", unsafe.Offsetof(KdDebuggerData64{}.IopTriageDumpDataBlocks), 0x310},
		{"KdDebuggerData64", "vf_crash_data_block", unsafe.Offsetof(KdDebuggerData64{}.VfCrashDataBlock), 0x318},
		{"KdDebuggerData64", "mm_bad_pages_detected", unsafe.Offsetof(KdDebuggerData64{}.MmBadPagesDetected), 0x320},
		{"KdDebuggerData64", "mm_zeroed_page_single_bit_errors_detected", unsafe.Offsetof(KdDebuggerData64{}.MmZeroedPageSingleBitErrorsDetected), 0x328},
		{"KdDebuggerData64", "etwp_debugger_data", unsafe.Offsetof(KdDebuggerData64{}.EtwpDebuggerData), 0x330},
		{"KdDebuggerData64", "offset_prcb_context", unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbContext), 0x338},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s.%s = %#x, want %#x", c.structure, c.field, c.got, c.want)
		}
	}
}

type testMemory struct {
	bytes map[uint64]byte
}

type region struct {
	base  uint64
	bytes []byte
}

func withRegions(regions ...region) *testMemory {
	m := &testMemory{bytes: map[uint64]byte{}}
	for _, r := range regions {
		for offset, b := range r.bytes {
			m.bytes[r.base+uint64(offset)] = b
		}
	}
	return m
}

func (m *testMemory) ReadVirtual(addr base.VirtAddr, buf []byte) error {
	for offset := range buf {
		b, ok := m.bytes[uint64(addr)+uint64(offset)]
		if !ok {
			return base.BadVirtualAddress(uint64(addr))
		}
		buf[offset] = b
	}
	return nil
}

func le64(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

func block(size int, kernelBase uint64) []byte {
	bytes := make([]byte, size)
	base.WriteU32(bytes, kdbgOwnerTagOffset, KDBG_OWNER_TAG)
	base.WriteU32(bytes, kdbgRemoteSizeOffset, uint32(size))
	base.WriteU64(bytes, kernBaseOffset, kernelBase)
	return bytes
}

func addr(v uint64) *base.VirtAddr {
	a := base.VirtAddr(v)
	return &a
}

func TestParsesOnlyFieldsPresentInRemoteSize(t *testing.T) {
	bytes := block(mmTotalCommitLimitOffset+8, 0xffff_f800_0000_0000)
	base.WriteU64(bytes, mmNumberOfPhysicalPagesOffset, 0x1234)
	base.WriteU64(bytes, mmTotalCommitLimitOffset, 0x5678)
	memory := withRegions(region{0x1000, bytes})

	parsed := LocateDebuggerDataBlock(memory, []DebuggerDataCandidate{{Address: 0x1000, Source: KernelSymbol}}, addr(0xffff_f800_0000_0000))
	if parsed == nil {
		t.Fatal("block not found")
	}

	if int(parsed.RemoteSize) != mmTotalCommitLimitOffset+8 {
		t.Errorf("remote size = %#x", parsed.RemoteSize)
	}
	if v, ok := parsed.MmNumberOfPhysicalPagesAddress(); !ok || v.Value != 0x1234 {
		t.Errorf("MmNumberOfPhysicalPages = %v %v", v, ok)
	}
	if v, ok := parsed.MmTotalCommitLimitAddress(); !ok || v.Value != 0x5678 {
		t.Errorf("MmTotalCommitLimit = %v %v", v, ok)
	}
	if _, ok := parsed.MmTotalCommittedPagesAddress(); ok {
		t.Error("MmTotalCommittedPages lies past the block's size")
	}
}

func TestFollowsAListHeadAndRejectsWrongKernel(t *testing.T) {
	head := uint64(0x1000)
	first := uint64(0x2000)
	headBytes := le64(first)
	bytes := block(knownPrefixSize, 0xffff_f800_1234_0000)
	copy(bytes[:8], le64(head))
	memory := withRegions(region{head, headBytes}, region{first, bytes})
	candidate := DebuggerDataCandidate{Address: base.VirtAddr(head), Source: KdVersion}

	if LocateDebuggerDataBlock(memory, []DebuggerDataCandidate{candidate}, addr(0xffff_f800_0000_0000)) != nil {
		t.Error("a block of another kernel was accepted")
	}
	found := LocateDebuggerDataBlock(memory, []DebuggerDataCandidate{candidate}, addr(0xffff_f800_1234_0000))
	if found == nil || found.Address != base.VirtAddr(first) {
		t.Errorf("found = %+v", found)
	}
}

func TestRejectsInvalidOwnerAndUnboundedSize(t *testing.T) {
	invalidOwner := make([]byte, kdbgHeaderSize)
	invalidSize := make([]byte, kdbgHeaderSize)
	base.WriteU32(invalidSize, kdbgOwnerTagOffset, KDBG_OWNER_TAG)
	base.WriteU32(invalidSize, kdbgRemoteSizeOffset, 0x4001)
	memory := withRegions(region{0x1000, invalidOwner}, region{0x2000, invalidSize})

	for _, address := range []uint64{0x1000, 0x2000} {
		if LocateDebuggerDataBlock(memory, []DebuggerDataCandidate{{Address: base.VirtAddr(address), Source: DumpHeader}}, nil) != nil {
			t.Errorf("block at %#x accepted", address)
		}
	}
}

func TestDecodeKdDebuggerData64(t *testing.T) {
	bytes := make([]byte, unsafe.Sizeof(KdDebuggerData64{}))
	base.WriteU64(bytes, kernBaseOffset, 0xfffff800_00000000)
	base.WriteU16(bytes, int(unsafe.Offsetof(KdDebuggerData64{}.OffsetPrcbContext)), 0x1234)
	data, ok := DecodeKdDebuggerData64(bytes)
	if !ok || data.KernBase != 0xfffff800_00000000 || data.OffsetPrcbContext != 0x1234 {
		t.Errorf("decoded %+v %v", data, ok)
	}
	if _, ok := DecodeKdDebuggerData64(bytes[:len(bytes)-1]); ok {
		t.Error("a short buffer decoded")
	}
}

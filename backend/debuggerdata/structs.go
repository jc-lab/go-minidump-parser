package debuggerdata

import "encoding/binary"

// ListEntry64 is a 64-bit LIST_ENTRY.
type ListEntry64 struct {
	Flink uint64
	Blink uint64
}

// DbgKdDebugDataHeader64 is copied from WDBGEXTS.H.
type DbgKdDebugDataHeader64 struct {
	// List links to other blocks.
	List ListEntry64
	// OwnerTag is the tag identifying the block's owner.
	OwnerTag uint32
	// Size is the size of the data block in bytes, including this header.
	Size uint32
}

// KdDebuggerData64 is KDDEBUGGER_DATA64, up to OffsetPrcbContext (Windows
// 7). The layout is C's: the padding fields stand where the C compiler
// inserts it, so the encoding/binary size equals the in-memory size and
// every field sits at its SDK offset.
//
// https://github.com/tpn/winsdk-10/blob/9b69fd26ac0c7d0b83d378dba01080e93349c2ed/Include/10.0.14393.0/um/WDBGEXTS.H#L1206C16-L1206C34
type KdDebuggerData64 struct {
	Header DbgKdDebugDataHeader64
	// Base address of kernel image
	KernBase uint64
	// `DbgBreakPointWithStatus` is a function which takes an argument
	// and hits a breakpoint. This field contains the address of the
	// breakpoint instruction. When the debugger sees a breakpoint
	// at this address, it may retrieve the argument from the first
	// argument register, or on x86 the eax register.
	BreakpointWithStatus uint64
	// Address of the saved context record during a bugcheck
	// N.B. This is an automatic in `KeBugcheckEx`'s frame, and
	// is only valid after a bugcheck.
	SavedContext uint64
	// The address of the thread structure is provided in the
	// `WAIT_STATE_CHANGE` packet.  This is the offset from the base of
	// the thread structure to the pointer to the kernel stack frame
	// for the currently active usermode callback.
	ThCallbackStack uint16
	// saved pointer to next callback frame
	NextCallback uint16
	// saved frame pointer
	FramePointer uint16
	// pad to a quad boundary
	PaeEnabled uint16
	// Address of the kernel callout routine.
	KiCallUserMode uint64
	// Address of the usermode entry point for callbacks (in ntdll).
	KeUserCallbackDispatcher      uint64
	PsLoadedModuleList            uint64
	PsActiveProcessHead           uint64
	PspCidTable                   uint64
	ExpSystemResourcesList        uint64
	ExpPagedPoolDescriptor        uint64
	ExpNumberOfPagedPools         uint64
	KeTimeIncrement               uint64
	KeBugCheckCallbackListHead    uint64
	KiBugcheckData                uint64
	IopErrorLogListHead           uint64
	ObpRootDirectoryObject        uint64
	ObpTypeObjectType             uint64
	MmSystemCacheStart            uint64
	MmSystemCacheEnd              uint64
	MmSystemCacheWs               uint64
	MmPfnDatabase                 uint64
	MmSystemPtesStart             uint64
	MmSystemPtesEnd               uint64
	MmSubsectionBase              uint64
	MmNumberOfPagingFiles         uint64
	MmLowestPhysicalPage          uint64
	MmHighestPhysicalPage         uint64
	MmNumberOfPhysicalPages       uint64
	MmMaximumNonPagedPoolInBytes  uint64
	MmNonPagedSystemStart         uint64
	MmNonPagedPoolStart           uint64
	MmNonPagedPoolEnd             uint64
	MmPagedPoolStart              uint64
	MmPagedPoolEnd                uint64
	MmPagedPoolInformation        uint64
	MmPageSize                    uint64
	MmSizeOfPagedPoolInBytes      uint64
	MmTotalCommitLimit            uint64
	MmTotalCommittedPages         uint64
	MmSharedCommit                uint64
	MmDriverCommit                uint64
	MmProcessCommit               uint64
	MmPagedPoolCommit             uint64
	MmExtendedCommit              uint64
	MmZeroedPageListHead          uint64
	MmFreePageListHead            uint64
	MmStandbyPageListHead         uint64
	MmModifiedPageListHead        uint64
	MmModifiedNoWritePageListHead uint64
	MmAvailablePages              uint64
	MmResidentAvailablePages      uint64
	PoolTrackTable                uint64
	NonPagedPoolDescriptor        uint64
	MmHighestUserAddress          uint64
	MmSystemRangeStart            uint64
	MmUserProbeAddress            uint64
	KdPrintCircularBuffer         uint64
	KdPrintCircularBufferEnd      uint64
	KdPrintWritePointer           uint64
	KdPrintRolloverCount          uint64
	MmLoadedUserImageList         uint64
	// NT 5.1 addition
	NtBuildLab         uint64
	KiNormalSystemCall uint64
	// NT 5.0 hotfix addition
	KiProcessorBlock          uint64
	MmUnloadedDrivers         uint64
	MmLastUnloadedDriver      uint64
	MmTriageActionTaken       uint64
	MmSpecialPoolTag          uint64
	KernelVerifier            uint64
	MmVerifierData            uint64
	MmAllocatedNonPagedPool   uint64
	MmPeakCommitment          uint64
	MmTotalCommitLimitMaximum uint64
	CmNtCsdVersion            uint64
	// NT 5.1 addition
	MmPhysicalMemoryBlock   uint64
	MmSessionBase           uint64
	MmSessionSize           uint64
	MmSystemParentTablePage uint64
	// Server 2003 addition
	MmVirtualTranslationBase         uint64
	OffsetKthreadNextProcessor       uint16
	OffsetKthreadTeb                 uint16
	OffsetKthreadKernelStack         uint16
	OffsetKthreadInitialStack        uint16
	OffsetKthreadApcProcess          uint16
	OffsetKthreadState               uint16
	OffsetKthreadBStore              uint16
	OffsetKthreadBStoreLimit         uint16
	SizeEprocess                     uint16
	OffsetEprocessPeb                uint16
	OffsetEprocessParentCid          uint16
	OffsetEprocessDirectoryTableBase uint16
	SizePrcb                         uint16
	OffsetPrcbDpcRoutine             uint16
	OffsetPrcbCurrentThread          uint16
	OffsetPrcbMhz                    uint16
	OffsetPrcbCpuType                uint16
	OffsetPrcbVendorString           uint16
	OffsetPrcbProcStateContext       uint16
	OffsetPrcbNumber                 uint16
	SizeEthread                      uint16
	_                                [6]byte // repr(C) padding before the next u64
	KdPrintCircularBufferPtr         uint64
	KdPrintBufferSize                uint64
	KeLoaderBlock                    uint64
	SizePcr                          uint16
	OffsetPcrSelfPcr                 uint16
	OffsetPcrCurrentPrcb             uint16
	OffsetPcrContainedPrcb           uint16
	OffsetPcrInitialBStore           uint16
	OffsetPcrBStoreLimit             uint16
	OffsetPcrInitialStack            uint16
	OffsetPcrStackLimit              uint16
	OffsetPrcbPcrPage                uint16
	OffsetPrcbProcStateSpecialReg    uint16
	GdtR0Code                        uint16
	GdtR0Data                        uint16
	GdtR0Pcr                         uint16
	GdtR3Code                        uint16
	GdtR3Data                        uint16
	GdtR3Teb                         uint16
	GdtLdt                           uint16
	GdtTss                           uint16
	Gdt64R3CmCode                    uint16
	Gdt64R3CmTeb                     uint16
	IopNumTriageDumpDataBlocks       uint64
	IopTriageDumpDataBlocks          uint64
	// Longhorn addition
	VfCrashDataBlock                    uint64
	MmBadPagesDetected                  uint64
	MmZeroedPageSingleBitErrorsDetected uint64
	// Windows 7 addition
	EtwpDebuggerData  uint64
	OffsetPrcbContext uint16
	// ...
	_ [6]byte // repr(C) tail padding
}

// DecodeKdDebuggerData64 decodes a KDDEBUGGER_DATA64 from the start of
// bytes; ok=false when bytes is shorter than the structure.
func DecodeKdDebuggerData64(bytes []byte) (KdDebuggerData64, bool) {
	var data KdDebuggerData64
	if _, err := binary.Decode(bytes, binary.LittleEndian, &data); err != nil {
		return KdDebuggerData64{}, false
	}
	return data, true
}

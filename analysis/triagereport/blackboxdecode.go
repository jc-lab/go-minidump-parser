package triagereport

import (
	"strings"

	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
)

// Windows' blackbox records in a crash dump's tagged data (dmp.TaggedBlock),
// decoded as WinDbg's !blackbox* commands decode them: the boot status data
// (bootstat.dat), NTFS's timeout records, the PnP event in progress,
// winlogon's state, and the PCI configuration snapshot. The layouts and
// checks follow WinDbg's ext.dll. Ported from src/analysis/blackbox.rs
// (which in ntoseye is its own module, src/analysis/blackbox.rs; it lives
// here because the report is its only user in this module).

// TaggedBlock is the block tagged tag, nil when the dump has none.
func TaggedBlock(blocks []dmp.TaggedBlock, tag *[16]byte) *dmp.TaggedBlock {
	for i := range blocks {
		if blocks[i].Tag == *tag {
			return &blocks[i]
		}
	}
	return nil
}

// TaggedData is the data of the block tagged tag; ok is false when the
// dump has none.
func TaggedData(blocks []dmp.TaggedBlock, tag *[16]byte) ([]byte, bool) {
	block := TaggedBlock(blocks, tag)
	if block == nil {
		return nil, false
	}
	return block.Data, true
}

func u8At(data []byte, offset int) uint8 {
	if offset < len(data) {
		return data[offset]
	}
	return 0
}

// BootStatus is the boot status data (RTL_BSD_DATA) the boot manager and
// the kernel keep in bootstat.dat. Sections past Version (its size) are
// absent.
type BootStatus struct {
	Version uint32 `json:"version"`
	// TruncatedTo is the block's size when it is smaller than Version says.
	TruncatedTo              *uint32         `json:"truncated_to"`
	ProductType              uint32          `json:"product_type"`
	AutoAdvancedBoot         bool            `json:"auto_advanced_boot"`
	AdvancedBootMenuTimeout  uint8           `json:"advanced_boot_menu_timeout"`
	LastBootSucceeded        bool            `json:"last_boot_succeeded"`
	LastBootShutdown         bool            `json:"last_boot_shutdown"`
	SleepInProgress          bool            `json:"sleep_in_progress"`
	PowerTransition          PowerTransition `json:"power_transition"`
	BootAttemptCount         uint8           `json:"boot_attempt_count"`
	LastBootCheckpoint       bool            `json:"last_boot_checkpoint"`
	Checksum                 uint8           `json:"checksum"`
	LastBootID               uint32          `json:"last_boot_id"`
	LastSuccessfulShutdownID uint32          `json:"last_successful_shutdown_boot_id"`
	// LastReportedAbnormalShutdownID is
	// last_reported_abnormal_shutdown_boot_id.
	LastReportedAbnormalShutdownID uint32               `json:"last_reported_abnormal_shutdown_boot_id"`
	ErrorInfo                      *BsdErrorInfo        `json:"error_info"`
	PowerButton                    *PowerButton         `json:"power_button"`
	TransitionExtension            *TransitionExtension `json:"transition_extension"`
	// FeatureConfigurationState is 0 uninitialized, 1 boot pending, 2 LKG
	// pending, 3 rollback pending, 4 committed.
	FeatureConfigurationState *uint32 `json:"feature_configuration_state"`
}

// PowerTransition is the power transition section of the boot status
// data.
type PowerTransition struct {
	PowerButtonTimestamp               uint64 `json:"power_button_timestamp"`
	SystemRunning                      bool   `json:"system_running"`
	ConnectedStandbyInProgress         bool   `json:"connected_standby_in_progress"`
	UserShutdownInProgress             bool   `json:"user_shutdown_in_progress"`
	SystemShutdownInProgress           bool   `json:"system_shutdown_in_progress"`
	SleepInProgress                    uint8  `json:"sleep_in_progress"`
	ConnectedStandbyScenarioInstanceID uint8  `json:"connected_standby_scenario_instance_id"`
	ConnectedStandbyEntryReason        uint8  `json:"connected_standby_entry_reason"`
	ConnectedStandbyExitReason         uint8  `json:"connected_standby_exit_reason"`
	SystemSleepTransitionsToOn         uint16 `json:"system_sleep_transitions_to_on"`
	LastReferenceTime                  uint64 `json:"last_reference_time"`
	LastReferenceTimeChecksum          uint32 `json:"last_reference_time_checksum"`
	LastUpdateBootID                   uint32 `json:"last_update_boot_id"`
}

// BsdErrorInfo is the error info section of the boot status data.
type BsdErrorInfo struct {
	BootID          uint32 `json:"boot_id"`
	RepeatCount     uint32 `json:"repeat_count"`
	OtherErrorCount uint32 `json:"other_error_count"`
	Code            uint32 `json:"code"`
	Status          uint32 `json:"status"`
}

// PowerButton is the power button section of the boot status data.
type PowerButton struct {
	LastPressTime                            uint64 `json:"last_press_time"`
	CumulativePressCount                     uint32 `json:"cumulative_press_count"`
	LastPressBootID                          uint16 `json:"last_press_boot_id"`
	LastPowerWatchdogStage                   uint8  `json:"last_power_watchdog_stage"`
	WatchdogArmed                            bool   `json:"watchdog_armed"`
	ShutdownInProgress                       bool   `json:"shutdown_in_progress"`
	LastReleaseTime                          uint64 `json:"last_release_time"`
	CumulativeReleaseCount                   uint32 `json:"cumulative_release_count"`
	LastReleaseBootID                        uint16 `json:"last_release_boot_id"`
	ErrorCount                               uint16 `json:"error_count"`
	CurrentConnectedStandbyPhase             uint8  `json:"current_connected_standby_phase"`
	TransitionLatestCheckpointID             uint32 `json:"transition_latest_checkpoint_id"`
	TransitionLatestCheckpointType           uint32 `json:"transition_latest_checkpoint_type"`
	TransitionLatestCheckpointSequenceNumber uint32 `json:"transition_latest_checkpoint_sequence_number"`
}

// TransitionExtension is the power transition extension of the boot status
// data.
type TransitionExtension struct {
	ShutdownDeviceType                      uint8  `json:"shutdown_device_type"`
	SetupInProgress                         bool   `json:"setup_in_progress"`
	OobeInProgress                          bool   `json:"oobe_in_progress"`
	SleepCheckpointSource                   uint8  `json:"sleep_checkpoint_source"`
	SleepCheckpoint                         uint8  `json:"sleep_checkpoint"`
	ConnectedStandbyEntryReasonCategory     uint8  `json:"connected_standby_entry_reason_category"`
	ConnectedStandbyExitReasonCategory      uint8  `json:"connected_standby_exit_reason_category"`
	ConnectedStandbyEntryScenarioInstanceID uint64 `json:"connected_standby_entry_scenario_instance_id"`
}

// FeatureConfigurationStateName is the name WinDbg gives a feature
// configuration state.
func FeatureConfigurationStateName(state uint32) (string, bool) {
	switch state {
	case 0:
		return "Uninitialized", true
	case 1:
		return "Boot Pending", true
	case 2:
		return "LKG Pending", true
	case 3:
		return "Rollback Pending", true
	case 4:
		return "Committed", true
	}
	return "", false
}

// DecodeBootStatus decodes the boot status data, read into a zeroed
// 200-byte record as WinDbg does; a version of 0x40 or less is not one it
// knows.
func DecodeBootStatus(block []byte) (*BootStatus, error) {
	var data [200]byte
	copy(data[:], block)
	version := base.ReadU32(data[:], 0)
	size := uint32(min(uint64(len(block)), 0xffff_ffff))
	extent, truncatedTo := version, (*uint32)(nil)
	if size < version {
		extent, truncatedTo = size, ptr(size)
	}
	if extent <= 0x40 {
		return nil, base.Errorf("unsupported bootstat.dat version %#x", version)
	}
	flags := data[0x18]
	extensionFlags := data[0x99]
	categories := data[0xaf]
	bsd := &BootStatus{
		Version:                 version,
		TruncatedTo:             truncatedTo,
		ProductType:             base.ReadU32(data[:], 4),
		AutoAdvancedBoot:        data[8] != 0,
		AdvancedBootMenuTimeout: data[9],
		LastBootSucceeded:       data[0xa] != 0,
		LastBootShutdown:        data[0xb] != 0,
		SleepInProgress:         data[0xc] != 0,
		PowerTransition: PowerTransition{
			PowerButtonTimestamp:               base.ReadU64(data[:], 0x10),
			SystemRunning:                      flags&1 != 0,
			ConnectedStandbyInProgress:         flags&2 != 0,
			UserShutdownInProgress:             flags&4 != 0,
			SystemShutdownInProgress:           flags&8 != 0,
			SleepInProgress:                    flags >> 4,
			ConnectedStandbyScenarioInstanceID: data[0x19],
			ConnectedStandbyEntryReason:        data[0x1a] & 0x3f,
			ConnectedStandbyExitReason:         data[0x1b] & 0x3f,
			SystemSleepTransitionsToOn:         base.ReadU16(data[:], 0x1c),
			LastReferenceTime:                  base.ReadU64(data[:], 0x20),
			LastReferenceTimeChecksum:          base.ReadU32(data[:], 0x28),
			LastUpdateBootID:                   base.ReadU32(data[:], 0x2c),
		},
		BootAttemptCount:               data[0x30],
		LastBootCheckpoint:             data[0x31] != 0,
		Checksum:                       data[0x32],
		LastBootID:                     base.ReadU32(data[:], 0x34),
		LastSuccessfulShutdownID:       base.ReadU32(data[:], 0x38),
		LastReportedAbnormalShutdownID: base.ReadU32(data[:], 0x3c),
	}
	if extent >= 0x58 {
		bsd.ErrorInfo = &BsdErrorInfo{
			BootID:          base.ReadU32(data[:], 0x40),
			RepeatCount:     base.ReadU32(data[:], 0x44),
			OtherErrorCount: base.ReadU32(data[:], 0x48),
			Code:            base.ReadU32(data[:], 0x4c),
			Status:          base.ReadU32(data[:], 0x50),
		}
	}
	if extent >= 0x88 {
		bsd.PowerButton = &PowerButton{
			LastPressTime:                            base.ReadU64(data[:], 0x58),
			CumulativePressCount:                     base.ReadU32(data[:], 0x60),
			LastPressBootID:                          base.ReadU16(data[:], 0x64),
			LastPowerWatchdogStage:                   data[0x66],
			WatchdogArmed:                            data[0x67]&1 != 0,
			ShutdownInProgress:                       data[0x67]&2 != 0,
			LastReleaseTime:                          base.ReadU64(data[:], 0x78),
			CumulativeReleaseCount:                   base.ReadU32(data[:], 0x80),
			LastReleaseBootID:                        base.ReadU16(data[:], 0x84),
			ErrorCount:                               base.ReadU16(data[:], 0x86),
			CurrentConnectedStandbyPhase:             data[0x88],
			TransitionLatestCheckpointID:             base.ReadU32(data[:], 0x8c),
			TransitionLatestCheckpointType:           base.ReadU32(data[:], 0x90),
			TransitionLatestCheckpointSequenceNumber: base.ReadU32(data[:], 0x94),
		}
	}
	if extent >= 0xa8 {
		bsd.TransitionExtension = &TransitionExtension{
			ShutdownDeviceType:                      data[0x98],
			SetupInProgress:                         extensionFlags&1 != 0,
			OobeInProgress:                          extensionFlags&2 != 0,
			SleepCheckpointSource:                   (extensionFlags >> 2) & 3,
			SleepCheckpoint:                         data[0x9a],
			ConnectedStandbyEntryReasonCategory:     categories & 0xf,
			ConnectedStandbyExitReasonCategory:      categories >> 4,
			ConnectedStandbyEntryScenarioInstanceID: base.ReadU64(data[:], 0xb0),
		}
	}
	if extent >= 0xb0 {
		bsd.FeatureConfigurationState = ptr(base.ReadU32(data[:], 0xb8))
	}
	return bsd, nil
}

// NtfsRecord is one NTFS blackbox record.
type NtfsRecord struct {
	// Kind is 1 slow I/O timeout, 2 oplock break timeout.
	Kind   uint32 `json:"kind"`
	Length uint32 `json:"length"`
	Irp    uint64 `json:"irp"`
	Scb    uint64 `json:"scb"`
	// Thread is a slow I/O timeout's waiting thread.
	Thread *uint64 `json:"thread"`
	// BreakReason is an oplock break's reason: 1 NtfsFsdSetInformation to
	// 5 NtfsFsdWrite.
	BreakReason         *uint32 `json:"break_reason"`
	OwnerProcessName    *string `json:"owner_process_name"`
	BreakingProcessName *string `json:"breaking_process_name"`
}

const (
	NtfsSlowIoTimeout      uint32 = 1
	NtfsOplockBreakTimeout uint32 = 2
)

// NtfsRecordKindName is the name WinDbg gives an NTFS record type.
func NtfsRecordKindName(kind uint32) string {
	switch kind {
	case 0:
		return "<Empty>"
	case NtfsSlowIoTimeout:
		return "Slow I/O Timeout"
	case NtfsOplockBreakTimeout:
		return "Oplock Break Timeout"
	}
	return "<Unknown>"
}

// NtfsBreakReasonName is the NTFS routine an oplock break reason names.
func NtfsBreakReasonName(reason uint32) string {
	switch reason {
	case 1:
		return "NtfsFsdSetInformation"
	case 2:
		return "NtfsFspDispatch"
	case 3:
		return "NtfsFsdCleanup"
	case 4:
		return "NtfsFsdCreate"
	case 5:
		return "NtfsFsdWrite"
	}
	return "<Unknown>"
}

func ntfsRecord(kind, length uint32, bytes []byte) NtfsRecord {
	qword := func(at int) uint64 {
		value, _ := base.GetU64(bytes, at)
		return value
	}
	name := func(at int) *string {
		var text string
		if at <= len(bytes) {
			text = base.CStringLossy(bytes[at:min(at+15, len(bytes))])
		}
		return &text
	}
	record := NtfsRecord{Kind: kind, Length: length}
	switch kind {
	case NtfsSlowIoTimeout:
		record.Irp, record.Scb, record.Thread = qword(0), qword(8), ptr(qword(16))
	case NtfsOplockBreakTimeout:
		record.Irp, record.Scb = qword(8), qword(16)
		reason, _ := base.GetU32(bytes, 24)
		record.BreakReason = &reason
		record.OwnerProcessName, record.BreakingProcessName = name(28), name(43)
	}
	return record
}

// DecodeNtfs is the NTFS blackbox's records: the slow I/O timeout slots in
// use, then the chained variable records. The header is a version (0), its
// total size, the offset of the first chained record, and a FILETIME; at
// 0x10, the number of 32-byte slow I/O slots and where they start.
func DecodeNtfs(data []byte) ([]NtfsRecord, error) {
	if len(data) < 0x10 {
		return nil, base.Errorf("NTFS blackbox data found, but truncated")
	}
	totalSize := int(base.ReadU16(data, 2))
	if totalSize < 0x10 {
		return nil, base.Errorf("NTFS blackbox data found, but with an invalid header")
	}
	if base.ReadU16(data, 0) != 0 {
		return nil, base.Errorf("NTFS blackbox data found, but of an unsupported version")
	}
	firstChained := int(base.ReadU16(data, 4))
	if len(data) < 0x18 {
		return nil, base.Errorf("NTFS blackbox data scan failed: the header does not fit the data")
	}
	slotCount := int(base.ReadU16(data, 0x10))
	slotsAt := int(base.ReadU16(data, 0x12))
	if (firstChained != 0 && firstChained+8 > len(data)) ||
		totalSize < 0x18 ||
		totalSize > len(data) ||
		slotsAt < 0x18 ||
		min(totalSize, len(data)) < slotsAt+32*slotCount {
		return nil, base.Errorf("NTFS blackbox data scan failed: the header does not fit the data")
	}
	records := []NtfsRecord{}
	for slot := range slotCount {
		bytes := data[slotsAt+32*slot : slotsAt+32*(slot+1)]
		if base.ReadU64(bytes, 0) != 0 || base.ReadU64(bytes, 8) != 0 {
			records = append(records, ntfsRecord(NtfsSlowIoTimeout, 32, bytes))
		}
	}
	at := firstChained
	// A chain that loops would never end; no blackbox holds more records
	// than its size has room for headers.
	for range len(data) / 8 {
		if at == 0 || at+8 > len(data) {
			break
		}
		kind := uint32(base.ReadU16(data, at))
		length := int(base.ReadU16(data, at+2))
		if at+length > len(data) {
			break
		}
		if kind != 0 {
			records = append(records, ntfsRecord(kind, uint32(length), data[at:at+length]))
		}
		at = int(base.ReadU16(data, at+4))
	}
	return records, nil
}

// PnpBlackbox is the PnP event in progress, or the last one.
type PnpBlackbox struct {
	// ActivityID is the activity GUID, braced and in upper case.
	ActivityID       string  `json:"activity_id"`
	ActivityTime     uint64  `json:"activity_time"`
	EventInformation int32   `json:"event_information"`
	EventInProgress  uint8   `json:"event_in_progress"`
	ProblemCode      uint32  `json:"problem_code"`
	VetoType         int32   `json:"veto_type"`
	DeviceID         string  `json:"device_id"`
	VetoString       *string `json:"veto_string"`
}

// DecodePnp decodes the PnP blackbox: fixed fields, the device ID from
// 0x2c, and the veto string at the offset stored at 0x28.
func DecodePnp(data []byte) (*PnpBlackbox, error) {
	if len(data) < 0x30 {
		return nil, base.Errorf("PnP blackbox data found, but truncated")
	}
	vetoAt := int(base.ReadU32(data, 0x28))
	var activity [16]byte
	copy(activity[:], data[:16])
	pnp := &PnpBlackbox{
		ActivityID:       dmp.FormatGUID(&activity, dmp.GuidBracedUpper),
		ActivityTime:     base.ReadU64(data, 0x10),
		EventInformation: int32(base.ReadU32(data, 0x18)),
		EventInProgress:  u8At(data, 0x1c),
		ProblemCode:      base.ReadU32(data, 0x20),
		VetoType:         int32(base.ReadU32(data, 0x24)),
		DeviceID:         base.Utf16leNulTerminated(data[0x2c:]),
	}
	if vetoAt != 0 && vetoAt < len(data) {
		pnp.VetoString = ptr(base.Utf16leNulTerminated(data[vetoAt:]))
	}
	return pnp, nil
}

// WinlogonBlackbox is what winlogon was doing.
type WinlogonBlackbox struct {
	ThreadName         string `json:"thread_name"`
	IsOperationPending int32  `json:"is_operation_pending"`
}

// DecodeWinlogon decodes the winlogon blackbox: version 1 and the block's
// own size, then the pending flag and the thread name.
func DecodeWinlogon(data []byte) (*WinlogonBlackbox, error) {
	if len(data) < 0x10 || base.ReadU32(data, 0) != 1 || int(base.ReadU32(data, 4)) != len(data) {
		return nil, base.Errorf("winlogon blackbox data found, but not of version 1 or not its own size")
	}
	return &WinlogonBlackbox{
		ThreadName:         base.Utf16leNulTerminated(data[0xc:]),
		IsOperationPending: int32(base.ReadU32(data, 8)),
	}, nil
}

// PciRecord is one function's configuration header as pci.sys recorded
// it.
type PciRecord struct {
	Bus      uint8  `json:"bus"`
	Device   uint8  `json:"device"`
	Function uint8  `json:"function"`
	VendorID uint16 `json:"vendor_id"`
	DeviceID uint16 `json:"device_id"`
	Command  uint16 `json:"command"`
	Status   uint16 `json:"status"`
	Revision uint8  `json:"revision"`
}

const (
	pciRecordSignature uint32 = 'P' | 'C'<<8 | 'f'<<16 | 'g'<<24
	pciRecordMin              = 0x7c
)

// DecodePci decodes pci.sys's records: each starts with PCfg and its size,
// holds the function's location at 12 and its configuration header from
// 60.
func DecodePci(data []byte) ([]PciRecord, error) {
	if len(data) < 0x80 {
		return nil, base.Errorf("PCI blackbox data found, but truncated")
	}
	records := []PciRecord{}
	at := 0
	for at+pciRecordMin <= len(data) {
		record := data[at:]
		size := int(base.ReadU32(record, 4))
		if base.ReadU32(record, 0) != pciRecordSignature || size < pciRecordMin {
			break
		}
		location := base.ReadU32(record, 12)
		records = append(records, PciRecord{
			Bus:      uint8(location >> 8),
			Device:   uint8(location) >> 3,
			Function: uint8(location) & 7,
			VendorID: base.ReadU16(record, 60),
			DeviceID: base.ReadU16(record, 62),
			Command:  base.ReadU16(record, 64),
			Status:   base.ReadU16(record, 66),
			Revision: record[68],
		})
		at += size
	}
	return records, nil
}

func flagLetters(value uint16, flags []struct {
	bit    uint16
	letter byte
}) string {
	var out strings.Builder
	for _, flag := range flags {
		if value&flag.bit != 0 {
			out.WriteByte(flag.letter)
		} else {
			out.WriteByte('.')
		}
	}
	return out.String()
}

// PciCommandFlags is the command register's flags as WinDbg lists them:
// I/O, memory, bus master, VGA palette snoop, parity error response, SERR.
func PciCommandFlags(command uint16) string {
	return flagLetters(command, []struct {
		bit    uint16
		letter byte
	}{{1, 'i'}, {2, 'm'}, {4, 'b'}, {0x20, 'v'}, {0x40, 'p'}, {0x100, 's'}})
}

// PciStatusFlags is the status register's flags as WinDbg lists them:
// capability list, 66 MHz, master data parity error, signaled target
// abort, signaled system error.
func PciStatusFlags(status uint16) string {
	return flagLetters(status, []struct {
		bit    uint16
		letter byte
	}{{0x10, 'c'}, {0x20, '6'}, {0x100, 'P'}, {0x800, 'A'}, {0x4000, 'S'}})
}

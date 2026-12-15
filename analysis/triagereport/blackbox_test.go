package triagereport

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// Ported from the tests of src/analysis/blackbox.rs.

// realBsd is the boot status block of a Windows 11 26100 kernel dump:
// WinDbg's !blackboxbsd on it reads these values, the connected standby
// exit reason 0 out of the byte 0xc0 that holds it in its low six bits.
func realBsd() []byte {
	data := make([]byte, 0xc8)
	copy(data, []byte{
		0xc8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x0c, 0xc0,
		0x00, 0x00, 0x40, 0x00, 0x9f, 0xfb, 0xb7, 0xc0, 0x5e, 0x55, 0xdd, 0x01, 0x0f, 0xc3,
		0x15, 0x19, 0xbc, 0x02, 0x00, 0x00, 0x01, 0x01, 0xcc, 0x00, 0xbc, 0x02, 0x00, 0x00,
		0xba, 0x02, 0x00, 0x00, 0xbb, 0x02, 0x00, 0x00,
	})
	copy(data[0xb0:], []byte{
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x01, 0x00, 0x00,
	})
	return data
}

func TestBootStatusReadsAsWindbgReadsARealBlock(t *testing.T) {
	bsd, err := DecodeBootStatus(realBsd())
	if err != nil {
		t.Fatal(err)
	}
	if bsd.Version != 0xc8 || bsd.ProductType != 1 || bsd.AdvancedBootMenuTimeout != 30 {
		t.Fatalf("version %#x, product %d, timeout %d", bsd.Version, bsd.ProductType, bsd.AdvancedBootMenuTimeout)
	}
	if !bsd.LastBootSucceeded || bsd.LastBootShutdown || bsd.AutoAdvancedBoot {
		t.Fatalf("boot flags %+v", bsd)
	}
	transition := &bsd.PowerTransition
	if !transition.SystemRunning || !transition.ConnectedStandbyInProgress {
		t.Fatalf("transition %+v", transition)
	}
	if transition.ConnectedStandbyEntryReason != 12 || transition.ConnectedStandbyExitReason != 0 {
		t.Fatalf("reasons %d, %d", transition.ConnectedStandbyEntryReason, transition.ConnectedStandbyExitReason)
	}
	if transition.LastReferenceTime != 0x01dd_555e_c0b7_fb9f || transition.LastReferenceTimeChecksum != 0x1915_c30f {
		t.Fatalf("reference time %#x, checksum %#x", transition.LastReferenceTime, transition.LastReferenceTimeChecksum)
	}
	if bsd.BootAttemptCount != 1 || bsd.Checksum != 0xcc {
		t.Fatalf("attempts %d, checksum %#x", bsd.BootAttemptCount, bsd.Checksum)
	}
	if bsd.LastBootID != 700 || bsd.LastSuccessfulShutdownID != 698 || bsd.LastReportedAbnormalShutdownID != 699 {
		t.Fatalf("boot ids %d, %d, %d", bsd.LastBootID, bsd.LastSuccessfulShutdownID, bsd.LastReportedAbnormalShutdownID)
	}
	if bsd.TransitionExtension == nil || bsd.TransitionExtension.ConnectedStandbyEntryScenarioInstanceID != 1 {
		t.Fatalf("extension %+v", bsd.TransitionExtension)
	}
	if bsd.FeatureConfigurationState == nil || *bsd.FeatureConfigurationState != 1 {
		t.Fatalf("feature configuration state %v", bsd.FeatureConfigurationState)
	}
	if name, ok := FeatureConfigurationStateName(1); !ok || name != "Boot Pending" {
		t.Fatalf("state 1 = %q", name)
	}
}

// The version is the record's size: smaller versions leave out the later
// sections, and a block shorter than its version reads only as far as it
// reaches.
func TestBootStatusSectionsFollowTheVersionAndTheBlock(t *testing.T) {
	short := realBsd()
	short[0] = 0x60
	bsd, err := DecodeBootStatus(short)
	if err != nil {
		t.Fatal(err)
	}
	if bsd.ErrorInfo == nil || bsd.PowerButton != nil || bsd.FeatureConfigurationState != nil {
		t.Fatalf("version 0x60 sections %+v", bsd)
	}
	truncated, err := DecodeBootStatus(realBsd()[:0x90])
	if err != nil {
		t.Fatal(err)
	}
	if truncated.TruncatedTo == nil || *truncated.TruncatedTo != 0x90 {
		t.Fatalf("truncated_to %v", truncated.TruncatedTo)
	}
	if truncated.PowerButton == nil || truncated.TransitionExtension != nil {
		t.Fatalf("truncated sections %+v", truncated)
	}
	old := realBsd()
	old[0] = 0x40
	if _, err := DecodeBootStatus(old); err == nil {
		t.Fatal("version 0x40 decoded")
	}
}

func ntfsHeader() []byte {
	data := make([]byte, 0x1000)
	copy(data, []byte{
		0x00, 0x00, 0x00, 0x10, 0x18, 0x01, 0x00, 0x00, 0xba, 0x1e, 0x9f, 0xdb, 0x5d, 0x55,
		0xdd, 0x01, 0x08, 0x00, 0x18, 0x00,
	})
	return data
}

// A real NTFS blackbox has eight empty slow I/O slots and no chained
// record; with a slot in use, an oplock break record and an unknown record
// chained after it, WinDbg lists them in that order with these values.
func TestNtfsRecordsComeFromUsedSlotsThenTheChain(t *testing.T) {
	if records, err := DecodeNtfs(ntfsHeader()); err != nil || len(records) != 0 {
		t.Fatalf("empty blackbox = %v, %v", records, err)
	}
	data := ntfsHeader()
	for index, value := range []uint64{0xffff_1111_1111_1110, 0xffff_2222_2222_2220, 0xffff_3333_3333_3330} {
		binary.LittleEndian.PutUint64(data[0x18+8*index:], value)
	}
	copy(data[0x118:], []byte{2, 0, 0x40, 0, 0x58, 0x01, 0, 0})
	binary.LittleEndian.PutUint64(data[0x120:], 0xffff_5555_5555_5550)
	binary.LittleEndian.PutUint64(data[0x128:], 0xffff_6666_6666_6660)
	binary.LittleEndian.PutUint32(data[0x130:], 4)
	copy(data[0x134:0x143], "OWNERPROCESS.EX")
	copy(data[0x143:0x152], "BREAKERPROC.EXE")
	copy(data[0x158:], []byte{7, 0, 0x10, 0, 0, 0, 0, 0})
	records, err := DecodeNtfs(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 {
		t.Fatalf("%d records, want 3", len(records))
	}
	if r := records[0]; r.Kind != 1 || r.Irp != 0xffff_1111_1111_1110 || r.Scb != 0xffff_2222_2222_2220 ||
		r.Thread == nil || *r.Thread != 0xffff_3333_3333_3330 {
		t.Fatalf("record 0 = %+v", r)
	}
	if r := records[1]; r.Kind != 2 || r.Length != 0x40 || r.BreakReason == nil || *r.BreakReason != 4 {
		t.Fatalf("record 1 = %+v", r)
	}
	if r := records[1]; r.Irp != 0xffff_5555_5555_5550 || r.Scb != 0xffff_6666_6666_6660 {
		t.Fatalf("record 1 = %+v", r)
	}
	if name := records[1].OwnerProcessName; name == nil || *name != "OWNERPROCESS.EX" {
		t.Fatalf("owner = %v", name)
	}
	if name := records[1].BreakingProcessName; name == nil || *name != "BREAKERPROC.EXE" {
		t.Fatalf("breaker = %v", name)
	}
	if r := records[2]; r.Kind != 7 || r.Length != 0x10 {
		t.Fatalf("record 2 = %+v", r)
	}
	versioned := ntfsHeader()
	versioned[0] = 1
	if _, err := DecodeNtfs(versioned); err == nil {
		t.Fatal("version 1 decoded")
	}
}

func utf16le(text string) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}

func TestPnpAndWinlogonReadAsWindbgReadsRealBlocks(t *testing.T) {
	pnp := make([]byte, 0x92)
	binary.LittleEndian.PutUint64(pnp[0x10:], 0x01dd_555e_2536_0b31)
	pnp[0x18] = 3
	pnp[0x20] = 24
	device := `SWD\MSDAS\{ce958e9a-424f-4c88-86f4-11314821e75a}`
	copy(pnp[0x2c:], utf16le(device))
	decoded, err := DecodePnp(pnp)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ActivityTime != 134_357_426_730_568_497 {
		t.Fatalf("activity time %d", decoded.ActivityTime)
	}
	if decoded.EventInformation != 3 || decoded.ProblemCode != 24 {
		t.Fatalf("event %d, problem %d", decoded.EventInformation, decoded.ProblemCode)
	}
	if decoded.DeviceID != device || decoded.VetoString != nil {
		t.Fatalf("device %q, veto %v", decoded.DeviceID, decoded.VetoString)
	}
	pnp[0x28] = 0x2c
	if decoded, err := DecodePnp(pnp); err != nil || decoded.VetoString == nil || *decoded.VetoString != device {
		t.Fatalf("veto = %+v, %v", decoded, err)
	}

	winlogon := []byte{1, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0}
	winlogon = append(winlogon, utf16le("WluiReleaseUI")...)
	winlogon = append(winlogon, make([]byte, 0x2a-len(winlogon))...)
	state, err := DecodeWinlogon(winlogon)
	if err != nil {
		t.Fatal(err)
	}
	if state.ThreadName != "WluiReleaseUI" || state.IsOperationPending != 0 {
		t.Fatalf("winlogon = %+v", state)
	}
	winlogon[4] = 0x30
	if _, err := DecodeWinlogon(winlogon); err == nil {
		t.Fatal("a block that is not its own size decoded")
	}
}

// pci.sys's first two records in a QEMU q35 guest: the host bridge and the
// PCIe root port WinDbg's !blackboxpci lists first.
func TestPciRecordsFollowTheirSizes(t *testing.T) {
	data := make([]byte, 0x80+0x7c)
	record := func(at int, location uint32, ids [4]uint16, revision uint8) {
		copy(data[at:], "PCfg")
		binary.LittleEndian.PutUint32(data[at+4:], 0x7c)
		binary.LittleEndian.PutUint32(data[at+12:], location)
		for index, value := range ids {
			binary.LittleEndian.PutUint16(data[at+60+2*index:], value)
		}
		data[at+68] = revision
	}
	record(0, 0, [4]uint16{0x8086, 0x29c0, 0x0007, 0x0000}, 0)
	record(0x7c, 8, [4]uint16{0x1b36, 0x0100, 0x0406, 0x0010}, 5)
	records, err := DecodePci(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("%d records, want 2", len(records))
	}
	if r := records[1]; r.Bus != 0 || r.Device != 1 || r.Function != 0 || r.DeviceID != 0x0100 || r.Revision != 5 {
		t.Fatalf("record 1 = %+v", r)
	}
	if flags := PciCommandFlags(records[0].Command); flags != "imb..." {
		t.Fatalf("command 0 = %q", flags)
	}
	if flags := PciCommandFlags(records[1].Command); flags != ".mb..." {
		t.Fatalf("command 1 = %q", flags)
	}
	if flags := PciStatusFlags(records[1].Status); flags != "c...." {
		t.Fatalf("status 1 = %q", flags)
	}
}

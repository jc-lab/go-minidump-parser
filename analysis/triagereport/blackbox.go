package triagereport

import (
	"fmt"

	"github.com/jc-lab/go-minidump-parser/nt/dmp"
)

// Blackbox findings: what each of the dump's blackbox records holds.
// Ported from src/analysis/triage_report/blackbox.rs.

// blackboxFindings are the blackboxes WinDbg's !analyze lists, each decoded
// to one line.
func blackboxFindings(blocks []dmp.TaggedBlock) []BlackboxFinding {
	kinds := []struct {
		kind    BlackboxKind
		name    string
		tag     *[16]byte
		command string
	}{
		{BlackboxPnp, "PnP", &dmp.PnpTag, "!blackboxpnp"},
		{BlackboxNtfs, "NTFS", &dmp.NtfsTag, "!blackboxntfs"},
		{BlackboxBsd, "BSD", &dmp.BsdTag, "!blackboxbsd"},
		{BlackboxWinlogon, "Winlogon", &dmp.WinlogonTag, "!blackboxwinlogon"},
	}
	findings := make([]BlackboxFinding, 0, len(kinds))
	for _, k := range kinds {
		finding := BlackboxFinding{Kind: k.kind, Name: k.name, Command: k.command, State: BlackboxState{Kind: BlackboxAbsent}}
		if data, ok := TaggedData(blocks, k.tag); ok {
			finding.Size = ptr(uint64(len(data)))
			if summary, err := summarizeBlackbox(k.kind, data); err == nil {
				finding.State = BlackboxState{Kind: BlackboxDecoded, Summary: summary}
			} else {
				finding.State = BlackboxState{Kind: BlackboxMalformed, Reason: err.Error()}
			}
		}
		findings = append(findings, finding)
	}
	return findings
}

func summarizeBlackbox(kind BlackboxKind, data []byte) (string, error) {
	switch kind {
	case BlackboxPnp:
		pnp, err := DecodePnp(data)
		if err != nil {
			return "", err
		}
		device := pnp.DeviceID
		if device == "" {
			device = "no device"
		}
		progress := "no event in progress"
		if pnp.EventInProgress != 0 {
			progress = "event in progress"
		}
		summary := fmt.Sprintf("%s, problem code %d, event information %d, %s",
			device, pnp.ProblemCode, pnp.EventInformation, progress)
		if pnp.VetoType != 0 || pnp.VetoString != nil {
			veto := ""
			if pnp.VetoString != nil {
				veto = *pnp.VetoString
			}
			summary += fmt.Sprintf(", veto type %d %s", pnp.VetoType, veto)
		}
		return summary, nil
	case BlackboxNtfs:
		records, err := DecodeNtfs(data)
		if err != nil {
			return "", err
		}
		count := func(kind uint32) int {
			n := 0
			for _, record := range records {
				if record.Kind == kind {
					n++
				}
			}
			return n
		}
		return fmt.Sprintf("%d slow I/O and %d oplock break timeout records",
			count(NtfsSlowIoTimeout), count(NtfsOplockBreakTimeout)), nil
	case BlackboxBsd:
		bsd, err := DecodeBootStatus(data)
		if err != nil {
			return "", err
		}
		succeeded := "did not succeed"
		if bsd.LastBootSucceeded {
			succeeded = "succeeded"
		}
		shutdown := "not shut down"
		if bsd.LastBootShutdown {
			shutdown = "shut down"
		}
		return fmt.Sprintf("last boot %s, %s; boot id %d, last successful shutdown in boot %d, last reported "+
			"abnormal shutdown in boot %d", succeeded, shutdown, bsd.LastBootID,
			bsd.LastSuccessfulShutdownID, bsd.LastReportedAbnormalShutdownID), nil
	case BlackboxWinlogon:
		winlogon, err := DecodeWinlogon(data)
		if err != nil {
			return "", err
		}
		pending := "no operation pending"
		if winlogon.IsOperationPending != 0 {
			pending = "operation pending"
		}
		return winlogon.ThreadName + ", " + pending, nil
	}
	return "", fmt.Errorf("unknown blackbox kind %q", kind)
}

package triagereport

import (
	"fmt"

	"github.com/jc-lab/go-minidump-parser/nt/bugchecks"
)

// Driver Verifier bugcheck analysis. Ported from
// src/analysis/triage_report/verifier.rs.

func verifierFinding(bugcheck *bugchecks.BugcheckAnalysis) *VerifierFinding {
	switch bugcheck.Code {
	case 0x0000_00c4, 0x0000_00c9, 0x0000_00e6, 0x0000_00f1, 0x0000_00f6, 0x0000_0bfe, 0x0000_0bff:
	default:
		return nil
	}
	var subcode uint64
	if len(bugcheck.Args) > 0 {
		subcode = bugcheck.Args[0].Value
	}
	knownDescription, known := bugchecks.VerifierViolation(bugcheck.Code, subcode)
	addresses := []VerifierAddress{}
	switch {
	case bugcheck.Code == 0x0000_00c4 && subcode == 0xf6 && len(bugcheck.Args) > 3:
		addresses = append(addresses, VerifierAddress{Role: "driver instruction", Address: bugcheck.Args[3].Value})
	case bugcheck.Code == 0x0000_00e6 && subcode == 0x26 && len(bugcheck.Args) > 2:
		addresses = append(addresses, VerifierAddress{Role: "DMA fault information", Address: bugcheck.Args[2].Value})
	}
	description := knownDescription
	if !known {
		description = fmt.Sprintf("unknown verifier subcode %#x", subcode)
	}
	arguments := make([]VerifierArgument, 0, len(bugcheck.Args))
	for _, arg := range bugcheck.Args {
		arguments = append(arguments, VerifierArgument{Value: arg.Value, Description: arg.Description})
	}
	var driver *string
	if bugcheck.Driver != nil {
		driver = ptr(*bugcheck.Driver)
	}
	return &VerifierFinding{
		BugcheckCode:       bugcheck.Code,
		BugcheckName:       bugcheck.Name,
		Subcode:            subcode,
		KnownSubcode:       known,
		SubcodeDescription: description,
		Arguments:          arguments,
		AssociatedDriver:   driver,
		Addresses:          addresses,
	}
}

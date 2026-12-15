package triagereport

import (
	"fmt"
	"strings"

	"github.com/jc-lab/go-minidump-parser/nt/guest"
)

// Failure signatures: the address-independent crash identity used to
// bucket failures. Ported from src/analysis/triage_report/signature.rs.

// located is a signature candidate: a symbol or module, where it came
// from, and the address it names (nil when it names none).
type located struct {
	text    string
	source  FailureSignatureSource
	address *uint64
}

func failureSignature(report *TriageReport) *FailureSignature {
	var (
		codeKind   FailureCodeKind
		code       uint32
		components []string
	)
	switch {
	case report.Bugcheck != nil:
		components = []string{fmt.Sprintf("bugcheck:%08x", report.Bugcheck.Code)}
		// Each 0x9F subtype is a different failure.
		if report.Power != nil {
			components = append(components, fmt.Sprintf("subtype:%x", report.Power.Failure.Subtype))
		}
		codeKind, code = FailureCodeBugcheck, report.Bugcheck.Code
	case report.Exception != nil:
		codeKind, code = FailureCodeException, report.Exception.Code
		components = []string{fmt.Sprintf("exception:%08x", report.Exception.Code)}
	default:
		return nil
	}

	// The recorded fault always outranks where the target happens to be
	// stopped: on a bugcheck that is DbgBreakPointWithStatus, which would
	// bucket every crash in a driver without symbols identically.
	var bugcheckSymbol, bugcheckModule *located
	if report.Bugcheck != nil && report.Bugcheck.Fault != nil {
		fault := report.Bugcheck.Fault
		ip := fault.IP
		if symbol, ok := stableSymbol(fault.Symbol); ok {
			bugcheckSymbol = &located{symbol, SignatureBugcheckFault, &ip}
		}
		module, ok := "", false
		if fault.Driver != nil {
			module, ok = *fault.Driver, true
		} else {
			module, ok = evidenceModuleForAddress(report, ip)
		}
		if ok {
			bugcheckModule = &located{canonicalModuleComponent(module), SignatureBugcheckFault, &ip}
		}
	}
	// A DRIVER_POWER_STATE_FAILURE names its driver in its parameters
	// rather than a fault address; that outranks the stack, which is the
	// power manager's watchdog.
	if bugcheckModule == nil {
		bugcheckModule = powerFailureModule(report)
	}
	frameSymbolAt := func(address uint64, source FailureSignatureSource) *located {
		if report.Backtrace == nil {
			return nil
		}
		for i := range report.Backtrace.Frames {
			frame := &report.Backtrace.Frames[i]
			if frame.IP != address {
				continue
			}
			if symbol, ok := stableSymbol(frameText(frame)); ok {
				ip := frame.IP
				return &located{symbol, source, &ip}
			}
			return nil
		}
		return nil
	}

	resolved := bugcheckSymbol
	if resolved == nil && bugcheckModule == nil {
		if report.Exception != nil {
			resolved = frameSymbolAt(report.Exception.Address, SignatureExceptionAddress)
		}
		if resolved == nil {
			if rip, ok := report.currentInstruction(); ok {
				resolved = frameSymbolAt(rip, SignatureCurrentInstruction)
			}
		}
		if resolved == nil && report.Backtrace != nil && len(report.Backtrace.Frames) > 0 {
			top := &report.Backtrace.Frames[0]
			if symbol, ok := stableSymbol(frameText(top)); ok {
				ip := top.IP
				resolved = &located{symbol, SignatureTopFrame, &ip}
			}
		}
	}

	signature := &FailureSignature{CodeKind: codeKind, Code: code}
	var where *located
	switch {
	case resolved != nil:
		symbol := resolved.text
		signature.Symbol = &symbol
		if module, _, ok := strings.Cut(symbol, "!"); ok {
			signature.Module = &module
		}
		signature.Source, where = resolved.source, resolved
	case bugcheckModule != nil:
		module := bugcheckModule.text
		signature.Module = &module
		signature.Source, where = bugcheckModule.source, bugcheckModule
	default:
		if best := bestSignatureModule(report); best != nil {
			module := best.text
			signature.Module = &module
			signature.Source, where = best.source, best
		} else {
			signature.Source = SignatureCodeOnly
		}
	}
	if where != nil && where.address != nil {
		signature.Address = where.address
		signature.RVA = rvaOf(report, *where.address)
	}

	if signature.Symbol != nil {
		components = append(components, "symbol:"+*signature.Symbol)
	} else if signature.Module != nil {
		components = append(components, "module:"+*signature.Module)
	}
	signature.Components = components
	signature.Bucket = strings.Join(components, "|")
	return signature
}

// stableSymbol is module!function of a symbol (or label), with the module
// canonical, the function lowercase and the offset dropped; ok is false
// when it names no function (module+0xoff, an address).
func stableSymbol(symbol string) (string, bool) {
	fields := strings.Fields(symbol)
	if len(fields) == 0 {
		return "", false
	}
	module, function, ok := strings.Cut(fields[0], "!")
	if !ok || module == "" || function == "" {
		return "", false
	}
	if name, _, ok := strings.Cut(function, "+0x"); ok {
		function = name
	} else if name, _, ok := strings.Cut(function, "+"); ok {
		function = name
	}
	if function == "" || strings.HasPrefix(function, "0x") {
		return "", false
	}
	return canonicalModuleComponent(module) + "!" + strings.ToLower(function), true
}

// powerFailureModule is the module of the driver a
// DRIVER_POWER_STATE_FAILURE names.
func powerFailureModule(report *TriageReport) *located {
	if report.Power == nil || report.Power.Failure.Culprit == nil {
		return nil
	}
	module := report.Power.Failure.Culprit.Driver.Module
	if module == nil {
		return nil
	}
	return &located{canonicalModuleComponent(*module), SignaturePowerFailureDriver, nil}
}

func bestSignatureModule(report *TriageReport) *located {
	if report.Exception != nil {
		address := report.Exception.Address
		if module, ok := evidenceModuleForAddress(report, address); ok {
			return &located{canonicalModuleComponent(module), SignatureExceptionAddress, &address}
		}
	}
	if rip, ok := report.currentInstruction(); ok {
		if module, ok := evidenceModuleForAddress(report, rip); ok {
			return &located{canonicalModuleComponent(module), SignatureCurrentInstruction, &rip}
		}
	}
	if report.Backtrace == nil || len(report.Backtrace.Frames) == 0 {
		return nil
	}
	ip := report.Backtrace.Frames[0].IP
	if module, ok := evidenceModuleForAddress(report, ip); ok {
		return &located{canonicalModuleComponent(module), SignatureTopFrame, &ip}
	}
	return nil
}

// UserFailureSignature is the failure signature of a user-mode minidump's
// exception: the code, then the function (or, without symbols, the module)
// of the first frame outside the system modules, so a raise in
// kernelbase!RaiseException buckets by its caller. When that frame is in no
// module (JIT-compiled code), the exception address's own function stands
// in: it is the stable evidence there is.
func UserFailureSignature(report *TriageReport) *FailureSignature {
	if report.User == nil || report.User.Exception == nil {
		return nil
	}
	exception := report.User.Exception
	components := []string{fmt.Sprintf("exception:%08x", exception.Code)}
	signature := &FailureSignature{CodeKind: FailureCodeException, Code: exception.Code}
	setSymbol := func(symbol string) {
		signature.Symbol = &symbol
		if module, _, ok := strings.Cut(symbol, "!"); ok {
			signature.Module = &module
		}
	}
	var address *uint64
	blamed := exception.BlamedFrame
	if blamed != nil && !(blamed.Owner.Kind == CodeOwnerModule && !blamed.Owner.System) {
		blamed = nil
	}
	switch {
	case blamed != nil:
		signature.Source = SignatureFirstNonSystemFrame
		if exception.FaultingFrame != nil && blamed.Index == *exception.FaultingFrame {
			signature.Source = SignatureExceptionAddress
		}
		if symbol, ok := stableSymbol(blamed.text()); ok {
			setSymbol(symbol)
		} else {
			module := guest.DeriveShortName(blamed.Owner.Name)
			signature.Module = &module
		}
		address = ptr(blamed.IP)
	default:
		signature.Source = SignatureExceptionAddress
		address = ptr(exception.Address)
		if symbol, ok := stableSymbol(exception.text()); ok {
			setSymbol(symbol)
		} else if exception.AddressOwner.Kind == CodeOwnerModule {
			module := guest.DeriveShortName(exception.AddressOwner.Name)
			signature.Module = &module
		} else {
			signature.Source, address = SignatureCodeOnly, nil
		}
	}
	if address != nil {
		signature.Address = address
		signature.RVA = rvaOf(report, *address)
	}
	if signature.Symbol != nil {
		components = append(components, "symbol:"+*signature.Symbol)
	} else if signature.Module != nil {
		components = append(components, "module:"+*signature.Module)
	}
	signature.Components = components
	signature.Bucket = strings.Join(components, "|")
	return signature
}

package triagereport

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jc-lab/go-minidump-parser/nt/bugchecks"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
)

// Culprit attribution: ranks the modules implicated by recorded evidence
// and names a non-kernel culprit when the evidence supports one. Ported
// from src/analysis/triage_report/culprit.rs.

type culpritCandidate struct {
	module     string
	confidence CulpritConfidence
	evidence   []CulpritEvidence
}

func culpritAttribution(report *TriageReport) *CulpritAttribution {
	var candidates []*culpritCandidate
	add := func(module string, confidence CulpritConfidence, evidence CulpritEvidence) {
		candidates = addCulpritEvidence(candidates, module, confidence, evidence)
	}
	if report.BrokenDriver != nil {
		add(*report.BrokenDriver, ConfidenceHigh, CulpritEvidence{
			Kind:   EvidenceRecordedBrokenDriver,
			Detail: "triage dump records this broken driver",
		})
	}
	if bugcheck := report.Bugcheck; bugcheck != nil {
		if bugcheck.Driver != nil {
			derivedFromFault := bugcheck.Fault != nil && bugcheck.Fault.Driver != nil &&
				namesMatch(*bugcheck.Driver, *bugcheck.Fault.Driver)
			if !derivedFromFault {
				add(*bugcheck.Driver, ConfidenceHigh, CulpritEvidence{
					Kind:   EvidenceRecordedBugcheckDriver,
					Detail: "bugcheck event records this driver",
				})
			}
		}
		if bugcheck.Fault != nil {
			if module, ok := evidenceModuleForAddress(report, bugcheck.Fault.IP); ok {
				add(module, ConfidenceMedium, CulpritEvidence{
					Kind:    EvidenceBugcheckFaultAddress,
					Detail:  "bugcheck fault address resolves to " + module,
					Address: ptr(bugcheck.Fault.IP),
				})
			}
		}
	}
	if power := report.Power; power != nil {
		if culprit := power.Failure.Culprit; culprit != nil && culprit.Driver.Module != nil {
			add(*culprit.Driver.Module, ConfidenceHigh, CulpritEvidence{
				Kind:    EvidencePowerFailureDriver,
				Detail:  culprit.Driver.Label() + " " + culprit.Reason,
				Address: ptr(culprit.Device),
			})
		}
		// The first frame outside the kernel on the stack of the thread
		// that holds the PnP lock: the driver it waits in or for.
		if frame, module, ok := pnpLockOwnerFrame(report, power); ok {
			add(module, ConfidenceMedium, CulpritEvidence{
				Kind:    EvidencePnpLockOwnerStack,
				Detail:  fmt.Sprintf("the thread holding the PnP lock runs %s in %s", frameText(frame), module),
				Address: ptr(frame.IP),
			})
		}
	}
	if report.Exception != nil {
		if module, ok := evidenceModuleForAddress(report, report.Exception.Address); ok {
			add(module, ConfidenceMedium, CulpritEvidence{
				Kind:    EvidenceExceptionAddress,
				Detail:  "exception address resolves to " + module,
				Address: ptr(report.Exception.Address),
			})
		}
	}
	if address, ok := report.currentInstruction(); ok {
		if module, ok := evidenceModuleForAddress(report, address); ok {
			add(module, ConfidenceLow, CulpritEvidence{
				Kind:    EvidenceCurrentInstruction,
				Detail:  "current instruction is inside " + module,
				Address: ptr(address),
			})
		}
	}
	if report.Backtrace != nil && len(report.Backtrace.Frames) > 0 {
		frame := &report.Backtrace.Frames[0]
		if module, ok := evidenceModuleForAddress(report, frame.IP); ok {
			add(module, ConfidenceLow, CulpritEvidence{
				Kind:    EvidenceTopFrame,
				Detail:  fmt.Sprintf("top frame %s is inside %s", frameText(frame), module),
				Address: ptr(frame.IP),
			})
		}
	}

	slices.SortStableFunc(candidates, func(left, right *culpritCandidate) int {
		if left.confidence != right.confidence {
			return int(right.confidence) - int(left.confidence)
		}
		if len(left.evidence) != len(right.evidence) {
			return len(right.evidence) - len(left.evidence)
		}
		return strings.Compare(left.module, right.module)
	})
	for _, candidate := range candidates {
		if !isKernelModule(candidate.module) ||
			(candidate.confidence == ConfidenceHigh && len(candidate.evidence) > 1) {
			return &CulpritAttribution{
				Subject:    CulpritSubject{Kind: SubjectModule, Module: candidate.module},
				Confidence: candidate.confidence,
				Evidence:   candidate.evidence,
			}
		}
	}
	return nil
}

// pnpLockOwnerFrame is the first frame, on the stacks of the threads that
// hold the PnP lock, in a module other than the kernel.
func pnpLockOwnerFrame(report *TriageReport, power *PowerFailureFinding) (*unwind.StackFrame, string, bool) {
	for i := range power.Threads {
		thread := &power.Threads[i]
		if thread.Role.Kind != PowerThreadPnpLockOwner || thread.Stack == nil {
			continue
		}
		for j := range thread.Stack.Frames {
			frame := &thread.Stack.Frames[j]
			if module, ok := evidenceModuleForAddress(report, frame.IP); ok && !isKernelModule(module) {
				return frame, module, true
			}
		}
	}
	return nil, "", false
}

func addCulpritEvidence(candidates []*culpritCandidate, module string, confidence CulpritConfidence,
	evidence CulpritEvidence) []*culpritCandidate {
	module = bugchecks.ModuleFilename(module)
	for _, candidate := range candidates {
		if !namesMatch(candidate.module, module) {
			continue
		}
		candidate.confidence = max(candidate.confidence, confidence)
		duplicate := slices.ContainsFunc(candidate.evidence, func(existing CulpritEvidence) bool {
			return existing.Kind == evidence.Kind && equalAddress(existing.Address, evidence.Address)
		})
		if !duplicate {
			candidate.evidence = append(candidate.evidence, evidence)
		}
		return candidates
	}
	return append(candidates, &culpritCandidate{
		module:     module,
		confidence: confidence,
		evidence:   []CulpritEvidence{evidence},
	})
}

func equalAddress(left, right *uint64) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func isKernelModule(name string) bool {
	return guest.DeriveShortName(name) == "nt"
}

// userSystemModules are the user-mode modules that are part of Windows or
// of a language runtime.
var userSystemModules = map[string]bool{
	"ntdll": true, "kernelbase": true, "kernel32": true, "wow64": true, "wow64win": true,
	"wow64cpu": true, "user32": true, "win32u": true, "gdi32": true, "gdi32full": true,
	"combase": true, "ole32": true, "oleaut32": true, "rpcrt4": true, "sechost": true,
	"advapi32": true, "msvcrt": true, "ucrtbase": true, "msvcp_win": true, "vcruntime140": true,
	"vcruntime140_1": true, "msvcp140": true, "clr": true, "coreclr": true, "mscorwks": true,
}

// IsUserSystemModule reports whether a user-mode module is part of Windows
// or of a language runtime: code that raises, dispatches, and rethrows
// exceptions on behalf of its caller (RaiseException, _CxxThrowException,
// the CLR's throw helpers), so a fault reported in it is blamed on the code
// that called it.
func IsUserSystemModule(name string) bool {
	return userSystemModules[guest.DeriveShortName(name)]
}

// UserCulpritAttribution is the culprit of a user-mode minidump's
// exception: the first frame outside the system modules on the faulting
// thread's stack. In a module, that module; in generated code a dynamic
// function table covers (JIT-compiled code), that code, with low
// confidence: no module or symbol says what it is. nil when that frame is
// in memory nothing describes as code, or every frame is in a system
// module.
func UserCulpritAttribution(report *TriageReport) *CulpritAttribution {
	if report.User == nil || report.User.Exception == nil || report.User.Exception.BlamedFrame == nil {
		return nil
	}
	exception := report.User.Exception
	frame := exception.BlamedFrame
	var subject CulpritSubject
	var place string
	switch {
	case frame.Owner.Kind == CodeOwnerModule && !frame.Owner.System:
		subject = CulpritSubject{Kind: SubjectModule, Module: frame.Owner.Name}
		place = frame.Owner.Name
	case frame.Owner.Kind == CodeOwnerDynamicCode:
		var caller *UserFrame
		if exception.ModuleCaller != nil {
			copied := *exception.ModuleCaller
			caller = &copied
		}
		subject = CulpritSubject{Kind: SubjectDynamicCode, DynamicCode: &DynamicCodeCulprit{
			Address:    frame.IP,
			TableStart: frame.Owner.TableStart,
			TableEnd:   frame.Owner.TableEnd,
			Caller:     caller,
		}}
		place = "JIT-compiled code"
	default:
		return nil
	}
	var evidence CulpritEvidence
	if exception.FaultingFrame != nil && frame.Index == *exception.FaultingFrame {
		evidence = CulpritEvidence{
			Kind:    EvidenceExceptionAddress,
			Detail:  "exception address resolves to " + place,
			Address: ptr(exception.Address),
		}
	} else {
		evidence = CulpritEvidence{
			Kind: EvidenceFirstNonSystemFrame,
			Detail: fmt.Sprintf("frame %02d %s is the first outside the system modules, in %s",
				frame.Index, frame.text(), place),
			Address: ptr(frame.IP),
		}
	}
	// A frame found by scanning the stack for return addresses may not be
	// a caller at all; generated code has no module or symbol to say what
	// it is.
	confidence := ConfidenceMedium
	if frame.Source == unwind.SourceScan || subject.Kind == SubjectDynamicCode {
		confidence = ConfidenceLow
	}
	return &CulpritAttribution{
		Subject:    subject,
		Confidence: confidence,
		Evidence:   []CulpritEvidence{evidence},
	}
}

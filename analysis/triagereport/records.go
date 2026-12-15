package triagereport

import (
	"encoding/json"

	"github.com/jc-lab/go-minidump-parser/base"
)

// FailureCodeKind is the canonical crash-code kind used by a failure
// signature: bugcheck or exception.
type FailureCodeKind string

const (
	FailureCodeBugcheck  FailureCodeKind = "bugcheck"
	FailureCodeException FailureCodeKind = "exception"
)

// FailureSignatureSource is the source of a failure signature's location:
// bugcheck_fault, exception_address, current_instruction, top_frame,
// power_failure_driver (the driver a 0x9F names), first_non_system_frame
// (on a user-mode minidump, the first frame outside the system modules), or
// code_only.
type FailureSignatureSource string

const (
	SignatureBugcheckFault      FailureSignatureSource = "bugcheck_fault"
	SignatureExceptionAddress   FailureSignatureSource = "exception_address"
	SignatureCurrentInstruction FailureSignatureSource = "current_instruction"
	SignatureTopFrame           FailureSignatureSource = "top_frame"
	// SignaturePowerFailureDriver is the driver a DRIVER_POWER_STATE_FAILURE
	// names: the one that holds the blocked power IRP, or the one whose
	// device or driver object the parameters give.
	SignaturePowerFailureDriver FailureSignatureSource = "power_failure_driver"
	// SignatureFirstNonSystemFrame is, on a user-mode minidump, the first
	// frame outside the system modules, which called the system code that
	// raised the exception.
	SignatureFirstNonSystemFrame FailureSignatureSource = "first_non_system_frame"
	SignatureCodeOnly            FailureSignatureSource = "code_only"
)

// FailureSignature is a deterministic identity for a failure that does not
// depend on addresses, so you can use it to compare failures.
//
// Without PDBs, Symbol is built from the PDB-free frame label
// (module!Export+0xoff), as ntoseye names code of a module whose PDB it
// lacks by the module's exports; a label without an export
// (module+0xoff) leaves Symbol nil and the bucket falls back to the module.
type FailureSignature struct {
	CodeKind FailureCodeKind `json:"code_kind"`
	// Code is the bugcheck or exception code.
	Code uint32 `json:"code"`
	// Module is the module at the failing location.
	Module *string `json:"module"`
	// Symbol is the symbol at the failing location.
	Symbol *string                `json:"symbol"`
	Source FailureSignatureSource `json:"source"`
	// Components are the ordered parts that make Bucket.
	Components []string `json:"components"`
	// Bucket is the failure bucket.
	Bucket string `json:"bucket"`
	// Address is the failing location the signature names, when it names
	// an address (not part of the bucket). Go addition: what a later step
	// with PDBs symbolizes to recompute Symbol.
	Address *uint64 `json:"address"`
	// RVA is Address's offset in the module (or unloaded driver) holding
	// it. Go addition.
	RVA *uint32 `json:"rva"`
}

// CulpritConfidence is how sure an attribution is: low, medium, or high.
// It orders low < medium < high.
type CulpritConfidence int

const (
	ConfidenceLow CulpritConfidence = iota
	ConfidenceMedium
	ConfidenceHigh
)

func (c CulpritConfidence) String() string {
	switch c {
	case ConfidenceLow:
		return "low"
	case ConfidenceMedium:
		return "medium"
	case ConfidenceHigh:
		return "high"
	}
	return "unknown"
}

// MarshalText renders the confidence as its tag.
func (c CulpritConfidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// CulpritEvidenceKind is what an item of culprit evidence is.
type CulpritEvidenceKind string

const (
	EvidenceRecordedBrokenDriver   CulpritEvidenceKind = "recorded_broken_driver"
	EvidenceRecordedBugcheckDriver CulpritEvidenceKind = "recorded_bugcheck_driver"
	EvidenceBugcheckFaultAddress   CulpritEvidenceKind = "bugcheck_fault_address"
	EvidenceExceptionAddress       CulpritEvidenceKind = "exception_address"
	EvidenceCurrentInstruction     CulpritEvidenceKind = "current_instruction"
	EvidenceTopFrame               CulpritEvidenceKind = "top_frame"
	// EvidencePowerFailureDriver: a DRIVER_POWER_STATE_FAILURE names the
	// driver.
	EvidencePowerFailureDriver CulpritEvidenceKind = "power_failure_driver"
	// EvidencePnpLockOwnerStack: the thread that holds the PnP lock in a
	// 0x9F/0x4 runs in the module.
	EvidencePnpLockOwnerStack CulpritEvidenceKind = "pnp_lock_owner_stack"
	// EvidenceFirstNonSystemFrame: on a user-mode minidump, the first frame
	// outside the system modules on the faulting thread's stack is in the
	// module.
	EvidenceFirstNonSystemFrame CulpritEvidenceKind = "first_non_system_frame"
)

// CulpritEvidence is one item of evidence for a culprit attribution.
type CulpritEvidence struct {
	Kind   CulpritEvidenceKind `json:"kind"`
	Detail string              `json:"detail"`
	// Address is the address that the evidence uses, if the evidence is an
	// address.
	Address *uint64 `json:"address"`
}

// CulpritAttribution is what the available evidence identifies as the
// cause of the crash: a module, or on a user-mode minidump, generated code
// no module holds. Absence means the evidence was not sufficient to name a
// non-kernel culprit.
type CulpritAttribution struct {
	Subject    CulpritSubject    `json:"subject"`
	Confidence CulpritConfidence `json:"confidence"`
	// Evidence is the evidence that points to the culprit.
	Evidence []CulpritEvidence `json:"evidence"`
}

// Module is the module the attribution names; ok is false for generated
// code.
func (a *CulpritAttribution) Module() (string, bool) {
	if a.Subject.Kind == SubjectModule {
		return a.Subject.Module, true
	}
	return "", false
}

// CulpritSubjectKind is what a culprit attribution names: module or
// dynamic_code.
type CulpritSubjectKind string

const (
	SubjectModule CulpritSubjectKind = "module"
	// SubjectDynamicCode is, on a user-mode minidump, code no module holds
	// that a dynamic function table covers: JIT-compiled or otherwise
	// generated code.
	SubjectDynamicCode CulpritSubjectKind = "dynamic_code"
)

// CulpritSubject is what a culprit attribution names: Kind module (Module,
// its name), or dynamic_code (DynamicCode: JIT-compiled or generated code
// that a dynamic function table covers, on a user-mode minidump). Its JSON
// form is ntoseye's tagged record: {"kind": "module", "module": name} or
// {"kind": "dynamic_code", "dynamic_code": {...}}.
type CulpritSubject struct {
	Kind        CulpritSubjectKind
	Module      string
	DynamicCode *DynamicCodeCulprit
}

func (s CulpritSubject) MarshalJSON() ([]byte, error) {
	if s.Kind == SubjectDynamicCode {
		return json.Marshal(struct {
			Kind        CulpritSubjectKind  `json:"kind"`
			DynamicCode *DynamicCodeCulprit `json:"dynamic_code"`
		}{s.Kind, s.DynamicCode})
	}
	return json.Marshal(struct {
		Kind   CulpritSubjectKind `json:"kind"`
		Module string             `json:"module"`
	}{s.Kind, s.Module})
}

// DynamicCodeCulprit is generated code a culprit attribution names: no
// module holds it, and a dynamic function table the process registered
// covers it.
type DynamicCodeCulprit struct {
	// Address is the blamed frame's address.
	Address uint64 `json:"address"`
	// TableStart and TableEnd are the dynamic function table covering it,
	// TableStart..TableEnd.
	TableStart uint64 `json:"table_start"`
	TableEnd   uint64 `json:"table_end"`
	// Caller is the first frame further out that a module holds: the module
	// code that called into the generated code.
	Caller *UserFrame `json:"caller"`
}

// VerifierArgument is a verifier bugcheck parameter and what it means for
// the subcode.
type VerifierArgument struct {
	Value       uint64 `json:"value"`
	Description string `json:"description"`
}

// VerifierAddress is an address in a verifier bugcheck, and its role.
type VerifierAddress struct {
	Role    string `json:"role"`
	Address uint64 `json:"address"`
}

// VerifierFinding is a Driver Verifier bugcheck, decoded from its subcode.
type VerifierFinding struct {
	BugcheckCode uint32 `json:"bugcheck_code"`
	BugcheckName string `json:"bugcheck_name"`
	// Subcode is the verifier subcode (the first bugcheck parameter).
	Subcode uint64 `json:"subcode"`
	// KnownSubcode is true if the decoder recognizes the subcode.
	KnownSubcode bool `json:"known_subcode"`
	// SubcodeDescription is what the subcode means, or "unknown verifier
	// subcode".
	SubcodeDescription string `json:"subcode_description"`
	// Arguments are the bugcheck parameters, with descriptions for the
	// subcode.
	Arguments []VerifierArgument `json:"arguments"`
	// AssociatedDriver is the driver the violation is attributed to.
	AssociatedDriver *string `json:"associated_driver"`
	// Addresses are the addresses in the parameters, with their roles.
	Addresses []VerifierAddress `json:"addresses"`
}

// WheaSectionKind is what a WHEA section holds: processor_generic, memory,
// pci_express, x64_processor, or unknown.
type WheaSectionKind string

const (
	WheaSectionProcessorGeneric WheaSectionKind = "processor_generic"
	WheaSectionMemory           WheaSectionKind = "memory"
	WheaSectionPciExpress       WheaSectionKind = "pci_express"
	WheaSectionX64Processor     WheaSectionKind = "x64_processor"
	WheaSectionUnknown          WheaSectionKind = "unknown"
)

// WheaSection is one section of a WHEA error record.
type WheaSection struct {
	// Offset is the section's offset in the record, in bytes.
	Offset uint32 `json:"offset"`
	// Length is the section's length in bytes.
	Length uint32 `json:"length"`
	// Severity is the section's error severity.
	Severity uint32 `json:"severity"`
	// SectionType is the section type GUID.
	SectionType string          `json:"section_type"`
	Kind        WheaSectionKind `json:"kind"`
}

// WheaRecord is a decoded WHEA error record.
type WheaRecord struct {
	Revision uint16 `json:"revision"`
	// Severity is the record's error severity (WHEA_ERROR_SEVERITY).
	Severity uint32 `json:"severity"`
	// Length is the record's length in bytes.
	Length   uint32        `json:"length"`
	Sections []WheaSection `json:"sections"`
}

// WheaRecordState is a WHEA error record, decoded (Decoded non-nil), or
// unavailable with the Reason. Its JSON form is ntoseye's tagged record:
// {"kind": "decoded", "decoded": {...}} or {"kind": "unavailable",
// "reason": ...}.
type WheaRecordState struct {
	Decoded *WheaRecord
	Reason  string
}

func (s WheaRecordState) MarshalJSON() ([]byte, error) {
	if s.Decoded != nil {
		return json.Marshal(struct {
			Kind    string      `json:"kind"`
			Decoded *WheaRecord `json:"decoded"`
		}{"decoded", s.Decoded})
	}
	return json.Marshal(struct {
		Kind   string `json:"kind"`
		Reason string `json:"reason"`
	}{"unavailable", s.Reason})
}

func wheaUnavailable(reason string) WheaRecordState { return WheaRecordState{Reason: reason} }

// WheaFinding is the WHEA error record of a hardware-error bugcheck.
type WheaFinding struct {
	// RecordAddress is the address of the record. nil if the bugcheck does
	// not give one.
	RecordAddress *uint64         `json:"record_address"`
	State         WheaRecordState `json:"state"`
}

// BlackboxKind is a blackbox record of a crash dump: pnp, ntfs, bsd, or
// winlogon.
type BlackboxKind string

const (
	BlackboxPnp      BlackboxKind = "pnp"
	BlackboxNtfs     BlackboxKind = "ntfs"
	BlackboxBsd      BlackboxKind = "bsd"
	BlackboxWinlogon BlackboxKind = "winlogon"
)

// BlackboxStateKind is what a dump holds of a blackbox.
type BlackboxStateKind string

const (
	// BlackboxDecoded: the dump has the block, and it decodes; Summary says
	// what it holds.
	BlackboxDecoded BlackboxStateKind = "decoded"
	// BlackboxMalformed: the dump has the block, but it does not decode.
	BlackboxMalformed BlackboxStateKind = "malformed"
	// BlackboxAbsent: the dump has no block for the blackbox.
	BlackboxAbsent BlackboxStateKind = "absent"
)

// BlackboxState is what a dump holds of a blackbox: decoded (with Summary,
// what it holds in one line), malformed (with the Reason), or absent. Its
// JSON form is ntoseye's tagged record.
type BlackboxState struct {
	Kind    BlackboxStateKind
	Summary string
	Reason  string
}

func (s BlackboxState) MarshalJSON() ([]byte, error) {
	switch s.Kind {
	case BlackboxDecoded:
		return json.Marshal(struct {
			Kind    BlackboxStateKind `json:"kind"`
			Summary string            `json:"summary"`
		}{s.Kind, s.Summary})
	case BlackboxMalformed:
		return json.Marshal(struct {
			Kind   BlackboxStateKind `json:"kind"`
			Reason string            `json:"reason"`
		}{s.Kind, s.Reason})
	}
	return json.Marshal(struct {
		Kind BlackboxStateKind `json:"kind"`
	}{BlackboxAbsent})
}

// BlackboxFinding is a blackbox record (pnp, ntfs, bsd, winlogon) of a
// crash dump: a block of its tagged data decoded as WinDbg's !blackbox*
// commands do.
type BlackboxFinding struct {
	Kind BlackboxKind `json:"kind"`
	// Name is PnP, NTFS, BSD, or Winlogon.
	Name string `json:"name"`
	// Command is the command that shows the whole record, such as
	// !blackboxpnp.
	Command string `json:"command"`
	// Size is the block's size in bytes. nil if the dump has no block.
	Size  *uint64       `json:"size"`
	State BlackboxState `json:"state"`
}

// KmdfLogFinding is the client driver whose In-Flight Recorder log
// Wdf01000 copied into a crash dump, and how many records it holds
// (!wdfkd.wdfcrashdump shows them). Decoding the log needs Wdf01000's PDB
// type layouts, so this package never builds one itself; KernelInput.KmdfLog
// carries one a PDB-capable step decoded.
type KmdfLogFinding struct {
	Driver  string `json:"driver"`
	Records int    `json:"records"`
}

// TriageCrashInfo is the process and thread that crashed, as a triage dump
// recorded them: it snapshots their EPROCESS and ETHREAD as raw bytes
// (dmp.DmpInfo.TriageProcessSnapshot / TriageThreadSnapshot). A field is
// nil if the dump does not record it.
//
// ntoseye decodes the snapshots with the kernel's PDB type layouts
// (_EPROCESS, _ETHREAD, _CLIENT_ID); that decoder is not ported, so this
// package never fills one itself. KernelInput.CrashContext carries one a
// PDB-capable step decoded.
type TriageCrashInfo struct {
	ProcessName     *string `json:"process_name"`
	ProcessID       *uint64 `json:"process_id"`
	ParentProcessID *uint64 `json:"parent_process_id"`
	// ExitStatus is the process's exit status (NTSTATUS).
	ExitStatus *int32 `json:"exit_status"`
	// CreateTime is when the process was created (FILETIME).
	CreateTime *uint64 `json:"create_time"`
	ThreadID   *uint64 `json:"thread_id"`
	// ThreadExitStatus is the thread's exit status (NTSTATUS).
	ThreadExitStatus *int32 `json:"thread_exit_status"`
}

// CreateTimeUTC is when the process was created (ISO 8601 UTC); ok is
// false if the recorded time does not convert.
func (c *TriageCrashInfo) CreateTimeUTC() (string, bool) {
	if c.CreateTime == nil {
		return "", false
	}
	return base.FiletimeToISO(*c.CreateTime)
}

// RunStatus is the part of ntoseye's session run status a dump report
// carries: a dump is never running, and the live-session fields (VTL
// state, partitions, attached and stopped process and thread, coherence,
// kernel base) are not ported.
type RunStatus struct {
	Running bool `json:"running"`
	// CurrentThread is the selected thread (a user dump's <pid>.<tid>) or
	// processor.
	CurrentThread string `json:"current_thread"`
	// Rip is the instruction pointer where the target stopped.
	Rip *uint64 `json:"rip"`
	// Symbol is the symbol at Rip. Always nil here: there is no PDB; see
	// Label.
	Symbol *string `json:"symbol"`
	// Label is Rip's PDB-free label (module!Export+0xoff, module+0xoff, or
	// the address). Go addition.
	Label *string `json:"label"`
}

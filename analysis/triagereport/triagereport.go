// Package triagereport is the presentation-free crash triage (!analyze -v)
// of a dump, without PDBs: the bugcheck or exception, the stack, the
// modules, the dump's own records (unloaded drivers, triage PRCB, broken
// driver, blackboxes, WHEA), a failure signature and a culprit.
//
// Ported from ntoseye's src/analysis/triage_report.rs and
// src/analysis/triage_report/{user,signature,culprit,verifier,whea,
// blackbox}.rs, and the blackbox decoders of src/analysis/blackbox.rs.
// ntoseye builds the report from a Session; here BuildUser and BuildKernel
// take what a dump reader has already gathered (UserInput, KernelInput).
//
// Where ntoseye reads a frame's symbol, this package reads its PDB-free
// label (unwind.StackFrame.Label: module!Export+0xoff, module+0xoff, or the
// address in hex), which is what ntoseye itself names code by for a module
// whose PDB it lacks (its symbol store indexes the module's exports).
// Record fields that carry a PDB symbol (UserFrame.Symbol,
// UserExceptionFinding.Symbol, RunStatus.Symbol) stay nil, with the label
// beside them, for a later step with PDBs to fill.
package triagereport

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/bugchecks"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
)

// TriageBacktraceLimit is the maximum number of frames collected for a
// one-shot triage report (ntoseye's TRIAGE_BACKTRACE_LIMIT).
const TriageBacktraceLimit = 64

// TriageReport is the one-shot crash triage report (!analyze), with the
// run status, the bugcheck or exception, the backtrace, the modules, the
// dump records, and the findings.
type TriageReport struct {
	// Status is the target's run status.
	Status RunStatus `json:"status"`
	// Bugcheck is the bugcheck, if the target is in a bugcheck.
	Bugcheck *bugchecks.BugcheckAnalysis `json:"bugcheck"`
	// Exception is the exception that a dump recorded.
	Exception *dmp.DmpException `json:"exception"`
	// SystemInfo is the system information of the dump.
	SystemInfo *dmp.DmpSystemInfo `json:"system_info"`
	// Backtrace is the stack of the current thread; nil if it was not
	// walked (see Warnings). Its JSON form is the frames, under
	// "backtrace", as ntoseye's backtrace property.
	Backtrace *unwind.StackTrace `json:"-"`
	// Modules are the loaded modules.
	Modules []guest.ModuleInfo `json:"modules"`
	// UnloadedDrivers are the drivers the system unloaded recently (on a
	// user dump, the unloaded modules), as the dump records them.
	UnloadedDrivers []dmp.UnloadedDriver `json:"unloaded_drivers"`
	// CrashContext is the process and thread that crashed, as a triage dump
	// recorded them.
	CrashContext *TriageCrashInfo `json:"crash_context"`
	// Prcb is the processor that crashed, as a triage dump recorded it.
	Prcb *dmp.TriagePrcbInfo `json:"prcb"`
	// BrokenDriver is the driver that the dump records as broken.
	BrokenDriver *string `json:"broken_driver"`
	// TriageOverflowed is true if the triage data of the dump overflowed.
	// nil if the target is not a kernel dump.
	TriageOverflowed *bool             `json:"triage_overflowed"`
	FailureSignature *FailureSignature `json:"failure_signature"`
	// Culprit is what the evidence identifies as the cause: a module, or on
	// a user-mode minidump, JIT-compiled code. nil if the evidence
	// identifies neither a non-kernel (or, on a user dump, non-system)
	// module nor generated code.
	Culprit *CulpritAttribution `json:"culprit"`
	// Verifier is the Driver Verifier violation of a verifier bugcheck.
	Verifier *VerifierFinding `json:"verifier"`
	// Whea is the hardware error record of a WHEA bugcheck.
	Whea       *WheaFinding      `json:"whea"`
	Blackboxes []BlackboxFinding `json:"blackboxes"`
	// KmdfLog is the KMDF driver whose In-Flight Recorder log the dump
	// holds.
	KmdfLog *KmdfLogFinding `json:"kmdf_log"`
	// Power is what a DRIVER_POWER_STATE_FAILURE names as stuck.
	Power *PowerFailureFinding `json:"power"`
	// User is what a user-mode minidump adds: the process, the exception
	// decoded, and the frame the failure is blamed on. nil for a kernel
	// target.
	User *UserDumpTriage `json:"user"`
	// Warnings are failures in best-effort data collection that did not
	// stop the report.
	Warnings []string `json:"warnings"`
}

// BacktraceFrames is the stack of the current thread; nil if it was not
// walked.
func (r *TriageReport) BacktraceFrames() []unwind.StackFrame {
	if r.Backtrace == nil {
		return nil
	}
	return r.Backtrace.Frames
}

// MarshalJSON adds the backtrace property (the frames) to the fields.
func (r TriageReport) MarshalJSON() ([]byte, error) {
	type fields TriageReport
	var frames []unwind.StackFrame
	if r.Backtrace != nil {
		frames = r.Backtrace.Frames
		if frames == nil {
			frames = []unwind.StackFrame{}
		}
	}
	return json.Marshal(struct {
		fields
		Backtrace []unwind.StackFrame `json:"backtrace"`
	}{fields(r), frames})
}

// KernelInput is what BuildKernel reads: a kernel dump's (full, kernel,
// bitmap, or triage) records and what the collector gathered from it.
// Every field is optional; what is missing leaves its part of the report
// empty.
type KernelInput struct {
	// Dump is the parsed kernel dump (dmp.DmpMem.Info()). It gives the
	// bugcheck (when Bugcheck is nil), the exception, system info,
	// unloaded drivers, triage PRCB, broken driver, overflow flag and the
	// tagged blocks the blackboxes are decoded from.
	Dump *dmp.DmpInfo
	// Arch is the target's architecture; zero means Dump.Arch(), else
	// the architecture of Dump.Context.
	Arch arch.Arch
	// Memory reads kernel virtual memory (dmp.DmpMem or its kernel address
	// space). It reads a WHEA bugcheck's WHEA_ERROR_RECORD; nil leaves the
	// record unread.
	Memory base.MemoryReader
	// Modules are the loaded kernel modules (guest.WalkKernelModulesNoPdb,
	// or a triage dump's TriageDrivers as ModuleInfos).
	Modules []guest.ModuleInfo
	// Backtrace is the stack of the bugcheck processor's current thread,
	// walked from that processor's context (unwind.Walker), at most
	// TriageBacktraceLimit frames. nil when it was not walked; say why in
	// Warnings ("backtrace: ...").
	Backtrace *unwind.StackTrace
	// Rip is the instruction pointer of the context the stack was walked
	// from (where the target stopped). nil means Backtrace's first frame.
	Rip *uint64
	// CurrentThread names the processor or thread Backtrace belongs to,
	// for RunStatus.CurrentThread (for example "0" for processor 0).
	CurrentThread string
	// Bugcheck is the bugcheck analysis; nil means DumpBugcheck(Dump, ...)
	// from the dump header.
	Bugcheck *bugchecks.BugcheckAnalysis
	// Label names an address without symbols; nil means the walker-style
	// fallback (module+0xoff, else the address). Pass unwind.Walker.Label
	// for module!Export+0xoff labels.
	Label func(address uint64) string
	// CrashContext, KmdfLog and Power are findings this package cannot
	// read without PDBs; a PDB-capable step may supply them.
	CrashContext *TriageCrashInfo
	KmdfLog      *KmdfLogFinding
	// Power is a 0x9F's finding; it is used only when the bugcheck is a
	// 0x9F, and then re-derives the signature and culprit.
	Power *PowerFailureFinding
	// Warnings are failures the collector met (module walk, unwind), copied
	// to the report.
	Warnings []string
}

// BuildKernel is the triage report of a kernel dump (ntoseye's
// TriageReport::build for a kernel target).
func BuildKernel(in KernelInput) *TriageReport {
	modules := in.Modules
	label := in.Label
	if label == nil {
		label = moduleLabeler(modules)
	}
	a := in.Arch
	if a == 0 && in.Dump != nil {
		if headerArch, ok := in.Dump.Arch(); ok {
			a = headerArch
		} else {
			a = in.Dump.Context.Arch()
		}
	}
	bugcheck := in.Bugcheck
	if bugcheck != nil {
		copied := *bugcheck
		bugcheck = &copied
	} else if in.Dump != nil {
		bugcheck = DumpBugcheck(in.Dump, a, modules, label)
	}
	var backtrace *unwind.StackTrace
	if in.Backtrace != nil {
		backtrace = &unwind.StackTrace{
			Frames:    slices.Clone(in.Backtrace.Frames),
			Truncated: in.Backtrace.Truncated,
		}
	}
	rip := in.Rip
	if rip == nil && backtrace != nil && len(backtrace.Frames) > 0 {
		ip := backtrace.Frames[0].IP
		rip = &ip
	}
	if bugcheck != nil && backtrace != nil {
		trimBugcheckCallbacks(backtrace)
	}
	// A bugcheck raised from a trap handler names no trap frame; the stack
	// crossed it on the way to the fault. ntoseye decodes that _KTRAP_FRAME
	// by PDB layout and records it in TrapFrames; without the layout only
	// the interrupted instruction (the frame's IP) is known, which is
	// enough for the fault.
	if bugcheck != nil && backtrace != nil && len(bugcheck.TrapFrames) == 0 && a == arch.Amd64 {
		if frame, ok := trapFrameOnStack(backtrace); ok &&
			bugchecks.TrapOnStackIsTheFault(bugcheck.Code) && bugcheck.Fault == nil && frame.IP != 0 {
			bugcheck.Fault = faultAt(modules, label, frame.IP)
			if bugcheck.Driver == nil {
				bugcheck.Driver = bugcheck.Fault.Driver
			}
		}
	}
	status := RunStatus{CurrentThread: in.CurrentThread, Rip: rip}
	if rip != nil {
		text := label(*rip)
		status.Label = &text
	}

	report := assemble(status, bugcheck, backtrace, modules, in.CrashContext, in.Dump)
	report.Warnings = append(report.Warnings, in.Warnings...)
	report.KmdfLog = in.KmdfLog
	if report.Whea != nil && report.Whea.RecordAddress != nil && in.Memory != nil {
		report.Whea.State = decodeWheaRecord(in.Memory, *report.Whea.RecordAddress)
	}
	if in.Power != nil && report.Bugcheck != nil && report.Bugcheck.Code == 0x9f {
		report.Power = in.Power
		report.FailureSignature = failureSignature(report)
		report.Culprit = culpritAttribution(report)
	}
	return report
}

// DumpBugcheck is the bugcheck a kernel dump's header records, analyzed
// without symbols (ntoseye's bugcheck_from_dump_info): the code's name and
// parameter meanings, the fault the parameters name (labelled, and its
// driver when a .sys module holds it), and the trap frame the parameters
// name, whose decoding needs the kernel's PDB. nil when the header holds
// no plausible bugcheck code.
func DumpBugcheck(dump *dmp.DmpInfo, a arch.Arch, modules []guest.ModuleInfo, label func(uint64) string) *bugchecks.BugcheckAnalysis {
	if dump == nil || !bugchecks.PlausibleBugcheckCode(uint64(dump.BugCheckCode)) {
		return nil
	}
	if label == nil {
		label = moduleLabeler(modules)
	}
	info := bugchecks.BugcheckInfo{Code: dump.BugCheckCode, Parameters: dump.BugCheckParameters}
	analysis := bugchecks.DescribeBugcheck(&info)
	if ip, ok := bugchecks.BugcheckFaultIP(&info); ok {
		analysis.Fault = faultAt(modules, label, ip)
	}
	if address, ok := bugchecks.BugcheckTrapFrameAddress(a, &info); ok {
		reason := "decoding a _KTRAP_FRAME needs the kernel's PDB type layout"
		analysis.TrapFrames = append(analysis.TrapFrames, bugchecks.BugcheckTrapFrame{
			Address: address,
			Error:   &reason,
		})
	}
	if analysis.Driver == nil && analysis.Fault != nil {
		analysis.Driver = analysis.Fault.Driver
	}
	source := "dump header"
	analysis.Source = &source
	return &analysis
}

// faultAt is the fault at ip: its label and the driver (a .sys module)
// holding it.
func faultAt(modules []guest.ModuleInfo, label func(uint64) string, ip uint64) *bugchecks.BugcheckFault {
	return &bugchecks.BugcheckFault{IP: ip, Symbol: label(ip), Driver: driverFilenameForAddress(modules, ip)}
}

// driverFilenameForAddress is the file name of the .sys module holding
// address (ntoseye's driver_filename_for_address over the module list).
func driverFilenameForAddress(modules []guest.ModuleInfo, address uint64) *string {
	module := moduleForAddress(modules, address)
	if module == nil {
		return nil
	}
	name := bugchecks.ModuleFilename(module.Name)
	if !strings.HasSuffix(strings.ToLower(name), ".sys") {
		return nil
	}
	return &name
}

// trapFrameOnStack is the innermost frame the walk reached by crossing a
// machine frame (a trap or interrupt): the instruction it interrupted
// (ntoseye's bugcheck_trap_frame_on_stack, without the _KTRAP_FRAME
// decode).
func trapFrameOnStack(trace *unwind.StackTrace) (unwind.StackFrame, bool) {
	for _, frame := range trace.Frames {
		if frame.MachineFrame != nil {
			return frame, true
		}
	}
	return unwind.StackFrame{}, false
}

func assemble(status RunStatus, bugcheck *bugchecks.BugcheckAnalysis, backtrace *unwind.StackTrace,
	modules []guest.ModuleInfo, crashContext *TriageCrashInfo, dump *dmp.DmpInfo) *TriageReport {
	report := &TriageReport{
		Status:          status,
		Bugcheck:        bugcheck,
		Backtrace:       backtrace,
		Modules:         nonNil(modules),
		UnloadedDrivers: []dmp.UnloadedDriver{},
		CrashContext:    crashContext,
		Blackboxes:      []BlackboxFinding{},
		Warnings:        []string{},
	}
	if dump != nil {
		report.Blackboxes = blackboxFindings(dump.TaggedBlocks)
		if dump.Exception != nil {
			exception := *dump.Exception
			exception.Parameters = slices.Clone(exception.Parameters)
			report.Exception = &exception
		}
		if dump.SystemInfo != nil {
			systemInfo := *dump.SystemInfo
			report.SystemInfo = &systemInfo
		}
		report.UnloadedDrivers = nonNil(slices.Clone(dump.UnloadedDrivers))
		if dump.TriagePrcbInfo != nil {
			prcb := *dump.TriagePrcbInfo
			report.Prcb = &prcb
		}
		if dump.BrokenDriver != nil {
			driver := *dump.BrokenDriver
			report.BrokenDriver = &driver
		}
		overflowed := dump.TriageOverflowed
		report.TriageOverflowed = &overflowed
	}
	report.FailureSignature = failureSignature(report)
	report.Culprit = culpritAttribution(report)
	if report.Bugcheck != nil {
		report.Verifier = verifierFinding(report.Bugcheck)
		report.Whea = wheaWithoutMemory(report.Bugcheck)
	}
	return report
}

// LoadedModuleIsRelevant reports whether a loaded module contains a
// directly recorded fault, exception, current-instruction, or stack-frame
// address (or is the recorded broken driver from a triage dump).
func (r *TriageReport) LoadedModuleIsRelevant(module *guest.ModuleInfo) bool {
	return r.recordedAddressIn(uint64(module.BaseAddress), uint64(module.EndAddress())) ||
		(r.BrokenDriver != nil && moduleNameMatches(*r.BrokenDriver, module))
}

// UnloadedDriverIsRelevant reports whether an unloaded-driver range
// contains a directly recorded address or its name matches the dump's
// recorded broken-driver metadata.
func (r *TriageReport) UnloadedDriverIsRelevant(driver *dmp.UnloadedDriver) bool {
	return r.recordedAddressIn(driver.StartAddress, driver.EndAddress) ||
		(r.BrokenDriver != nil && namesMatch(*r.BrokenDriver, driver.Name))
}

// currentInstruction is the instruction the evidence takes as current:
// where the target stopped, unless the backtrace starts at the bugcheck's
// nt!KeBugCheckEx frame below it (see trimBugcheckCallbacks), where a dump
// that Windows wrote would have stopped.
func (r *TriageReport) currentInstruction() (uint64, bool) {
	if r.Status.Rip == nil {
		return 0, false
	}
	rip := *r.Status.Rip
	if r.Backtrace != nil && len(r.Backtrace.Frames) > 0 {
		top := &r.Backtrace.Frames[0]
		if r.Bugcheck != nil && top.IP != rip && symbolIsFunction(frameText(top), "nt!KeBugCheckEx") {
			return top.IP, true
		}
	}
	return rip, true
}

func (r *TriageReport) recordedAddressIn(start, end uint64) bool {
	if start >= end {
		return false
	}
	contains := func(address uint64) bool { return address >= start && address < end }
	if r.Status.Rip != nil && contains(*r.Status.Rip) {
		return true
	}
	if r.Exception != nil && contains(r.Exception.Address) {
		return true
	}
	if r.Bugcheck != nil && r.Bugcheck.Fault != nil && contains(r.Bugcheck.Fault.IP) {
		return true
	}
	if r.Backtrace != nil {
		for i := range r.Backtrace.Frames {
			if contains(r.Backtrace.Frames[i].IP) {
				return true
			}
		}
	}
	return false
}

// trimBugcheckCallbacks starts a bugcheck's stack at its nt!KeBugCheckEx
// frame, dropping the bugcheck callbacks that nt!KeBugCheck2 runs above
// it. A dump that Windows writes holds the context KeBugCheckEx captured.
// A dump that QEMU writes (dump-guest-memory -w) holds the registers at
// dump time, which libvirt takes when pvpanic's callback reports the
// crash: pvpanic+0x10cf <- nt!KiScanBugCheckCallbackList <- nt!KeBugCheck2
// <- nt!KeBugCheckEx. That callback is not where the crash happened.
//
// Without PDBs a frame's label names nt!KeBugCheckEx (an export of the
// kernel) but not nt!KeBugCheck2 (not exported), so such a stack is only
// trimmed once a symbolizer has named its frames.
func trimBugcheckCallbacks(trace *unwind.StackTrace) {
	bugcheck := slices.IndexFunc(trace.Frames, func(frame unwind.StackFrame) bool {
		return symbolIsFunction(frameText(&frame), "nt!KeBugCheckEx")
	})
	if bugcheck < 0 {
		return
	}
	if slices.ContainsFunc(trace.Frames[:bugcheck], func(frame unwind.StackFrame) bool {
		return symbolIsFunction(frameText(&frame), "nt!KeBugCheck2")
	}) {
		trace.Frames = slices.Delete(trace.Frames, 0, bugcheck)
	}
}

// frameText is the text ntoseye reads as a frame's symbol: here, its
// PDB-free label.
func frameText(frame *unwind.StackFrame) string { return frame.Label }

// symbolIsFunction reports whether a frame's symbol
// (nt!KeBugCheckEx+0x107) is in function.
func symbolIsFunction(symbol, function string) bool {
	fields := strings.Fields(symbol)
	first := ""
	if len(fields) > 0 {
		first = fields[0]
	}
	name, _, _ := strings.Cut(first, "+")
	return strings.EqualFold(name, function)
}

func moduleForAddress(modules []guest.ModuleInfo, address uint64) *guest.ModuleInfo {
	for i := range modules {
		if modules[i].ContainsAddress(base.VirtAddr(address)) {
			return &modules[i]
		}
	}
	return nil
}

// evidenceModuleForAddress is the name of the loaded module, else the
// unloaded driver, holding address.
func evidenceModuleForAddress(report *TriageReport, address uint64) (string, bool) {
	if module := moduleForAddress(report.Modules, address); module != nil {
		return module.Name, true
	}
	for _, driver := range report.UnloadedDrivers {
		if address >= driver.StartAddress && address < driver.EndAddress {
			return driver.Name, true
		}
	}
	return "", false
}

// rvaOf is address's offset in the loaded module, else the unloaded
// driver, holding it.
func rvaOf(report *TriageReport, address uint64) *uint32 {
	if module := moduleForAddress(report.Modules, address); module != nil {
		rva := uint32(address - uint64(module.BaseAddress))
		return &rva
	}
	for _, driver := range report.UnloadedDrivers {
		if address >= driver.StartAddress && address < driver.EndAddress {
			rva := uint32(address - driver.StartAddress)
			return &rva
		}
	}
	return nil
}

// moduleStem is name's file name without a .sys or .exe extension.
func moduleStem(name string) string {
	filename := bugchecks.ModuleFilename(name)
	if i := strings.LastIndex(filename, "."); i >= 0 {
		extension := filename[i+1:]
		if strings.EqualFold(extension, "sys") || strings.EqualFold(extension, "exe") {
			return filename[:i]
		}
	}
	return filename
}

func canonicalModuleComponent(name string) string {
	return strings.ToLower(moduleStem(name))
}

func moduleNameMatches(recorded string, module *guest.ModuleInfo) bool {
	return namesMatch(recorded, module.Name) || namesMatch(recorded, module.ShortName)
}

func namesMatch(left, right string) bool {
	return strings.EqualFold(moduleStem(left), moduleStem(right))
}

// moduleLabeler is the label an unwind.Walker gives an address when its
// module's exports do not name it: module+0xoff (the module's short name),
// else the address in hex.
func moduleLabeler(modules []guest.ModuleInfo) func(uint64) string {
	return func(address uint64) string {
		module := moduleForAddress(modules, address)
		if module == nil {
			return fmt.Sprintf("%#x", address)
		}
		return fmt.Sprintf("%s+%#x", module.ShortName, address-uint64(module.BaseAddress))
	}
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

func ptr[T any](value T) *T { return &value }

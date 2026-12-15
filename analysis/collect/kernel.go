package collect

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/jc-lab/go-minidump-parser/analysis/triagereport"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
)

// CollectKernel collects the report of a kernel crash dump.
func CollectKernel(dump *dmp.DmpMem, opts Options) *Report {
	info := dump.Info()
	a := dump.Arch()
	report := &Report{
		SchemaVersion: SchemaVersion,
		Dump: DumpSummary{
			Kind: KernelDump,
			Arch: a,
			Type: dump.HeaderDumpType().String(),
		},
	}
	if info.IsTriage {
		report.Dump.TriageSignatureValid = ptr(info.TriageSignatureValid)
		report.Dump.TriageOverflowed = ptr(info.TriageOverflowed)
	}
	if system := info.SystemInfo; system != nil {
		if text, ok := system.SystemTimeUTC(); ok {
			report.Dump.Time = ptr(text)
		}
		report.System = &SystemSummary{
			MajorVersion: system.MajorVersion,
			BuildNumber:  system.MinorVersion,
			ProductType:  system.ProductType,
			Product:      productName(system.ProductType),
			Processors:   ptr(info.NumberProcessors),
		}
		if upTime, ok := system.SystemUpTimeSecs(); ok {
			report.System.UpTimeSeconds = ptr(upTime)
		}
	}

	if e := info.Exception; e != nil {
		report.Exception = &Exception{
			Code:       e.Code,
			CodeName:   ptr(e.CodeName()),
			Flags:      e.Flags,
			Address:    e.Address,
			Parameters: e.Parameters,
		}
	}

	kd, kdErr := LocateKernelDebuggerData(dump, info)
	if kdErr != nil {
		notef(&report.Notes, "debugger data: %v", kdErr)
		kd = nil
	} else {
		report.DebuggerData = &DebuggerDataSummary{
			Address:            uint64(kd.Address),
			Source:             kd.Source,
			KernBase:           kd.Data.KernBase,
			PsLoadedModuleList: kd.Data.PsLoadedModuleList,
			KiProcessorBlock:   kd.Data.KiProcessorBlock,
			Complete:           kd.Complete,
		}
	}

	modules, moduleList := kernelModules(dump, info, kd)
	report.Modules, report.ModuleList = newModules(modules), moduleList
	for _, d := range info.UnloadedDrivers {
		size := uint64(0)
		if d.EndAddress > d.StartAddress {
			size = d.EndAddress - d.StartAddress
		}
		report.UnloadedModules = append(report.UnloadedModules, UnloadedModule{
			Name: d.Name,
			Base: d.StartAddress,
			Size: size,
		})
	}

	backend := dmp.NewDmpBackend(info)
	count := backend.ProcessorCount()
	var kthreads []base.VirtAddr
	readContexts := false
	if kd != nil {
		saved := ReadProcessorContexts(dump, a, &kd.Data, count, info.OffsetPrcbContext)
		readContexts = slices.ContainsFunc(saved.Contexts, func(c []byte) bool { return c != nil })
		backend.SetProcessorContexts(saved.Contexts, nil, saved.Warnings)
		kthreads = CurrentThreads(dump, &kd.Data, count)
	}
	if prcb := info.TriagePrcbInfo; !readContexts && prcb != nil && prcb.ProcessorNumber != 0 && int(prcb.ProcessorNumber) < count && !backend.HeaderContextIsEmpty() {
		// A triage dump holds no PRCB to match the header context against
		// (it does not capture KiProcessorBlock's targets), so ntoseye
		// re-seats it on CPU 0; the triage data names the processor that
		// bugchecked, so it goes there instead.
		contexts := make([][]byte, count)
		contexts[0] = make([]byte, a.ContextSize())
		contexts[prcb.ProcessorNumber] = contextRecord(a, info.Context.Bytes())
		backend.SetProcessorContexts(contexts, nil, nil)
	}
	report.Notes = append(report.Notes, backend.TakeNotices()...)
	if cs := info.TriageCallStack; cs != nil {
		report.TriageCallStack = readStack(dump, cs.TopOfStack, int(cs.Size))
	}

	walker := &unwind.Walker{
		Arch:    a,
		Memory:  dump,
		Modules: modules,
		OnDisk:  opts.OnDisk,
	}
	// ntoseye's bugcheck_from_dump_info, with the fault labeled without
	// symbols (module!Export+0xoff or module+0xoff).
	report.Bugcheck = triagereport.DumpBugcheck(info, a, modules, walker.Label)

	ids := backend.ThreadList()
	for i := range count {
		out := Thread{Processor: ptr(i)}
		if i < len(ids) {
			out.ID = ids[i]
		}
		if i < len(kthreads) && kthreads[i] != 0 {
			out.KThread = ptr(uint64(kthreads[i]))
		}
		registers, err := backend.ProcessorRegisters(i)
		if err != nil {
			out.ContextError = errorText(err)
		} else {
			out.Context = contextRecord(a, registers)
			out.Registers, out.Stack, out.Frames, out.FramesTruncated = walkFrom(walker, out.Context, opts)
		}
		report.Threads = append(report.Threads, out)
	}
	if count > 0 {
		report.FaultingThread = ptr(backend.CurrentProcessor())
	}
	if prcb := info.TriagePrcbInfo; prcb != nil && report.FaultingThread != nil && *report.FaultingThread < len(report.Threads) {
		thread := &report.Threads[*report.FaultingThread]
		if thread.KThread == nil && prcb.CurrentThread != 0 {
			thread.KThread = ptr(prcb.CurrentThread)
		}
	}
	report.Triage = triagereport.BuildKernel(kernelTriageInput(report, info, dump, modules, walker))
	report.Triage.Modules = nil
	return report
}

// kernelTriageInput is what the triage report reads: the bugcheck
// processor's walk, as the report's thread holds it.
func kernelTriageInput(report *Report, info *dmp.DmpInfo, dump *dmp.DmpMem, modules []guest.ModuleInfo, walker *unwind.Walker) triagereport.KernelInput {
	input := triagereport.KernelInput{
		Dump:     info,
		Arch:     walker.Arch,
		Memory:   dump,
		Modules:  modules,
		Bugcheck: report.Bugcheck,
		Label:    walker.Label,
		Warnings: append([]string(nil), report.Notes...),
	}
	if report.FaultingThread == nil {
		input.Warnings = append(input.Warnings, "backtrace: the bugcheck processor is unknown")
		return input
	}
	thread := report.Threads[*report.FaultingThread]
	input.CurrentThread = strconv.Itoa(*report.FaultingThread)
	if thread.Context == nil {
		reason := "no context"
		if thread.ContextError != nil {
			reason = *thread.ContextError
		}
		input.Warnings = append(input.Warnings, "backtrace: "+reason)
		return input
	}
	frames := thread.Frames
	truncated := thread.FramesTruncated
	if extra := len(frames) - triagereport.TriageBacktraceLimit; extra > 0 {
		frames, truncated = frames[:triagereport.TriageBacktraceLimit], truncated+extra
	}
	input.Backtrace = &unwind.StackTrace{Frames: frames, Truncated: truncated}
	if pc, ok := thread.Registers[walker.Arch.PcRegister()]; ok {
		input.Rip = &pc
	}
	return input
}

// kernelModules is the kernel's module list without a PDB: a triage dump's
// driver list, else a walk of PsLoadedModuleList from the dump header (or
// the debugger data). Each module is completed from its PE header in memory
// where that is readable, which gives the CodeView record a symbolizer
// needs.
func kernelModules(dump *dmp.DmpMem, info *dmp.DmpInfo, kd *KernelDebuggerData) ([]guest.ModuleInfo, ModuleListSummary) {
	if len(info.TriageDrivers) > 0 {
		modules := make([]guest.ModuleInfo, 0, len(info.TriageDrivers))
		for i := range info.TriageDrivers {
			module := info.TriageDrivers[i].ToModuleInfo()
			guest.EnrichFromImage(dump, &module)
			modules = append(modules, module)
		}
		return modules, ModuleListSummary{Source: FromTriageDriverList, Complete: true}
	}
	head := info.PsLoadedModuleList
	if head == 0 && kd != nil {
		head = kd.Data.PsLoadedModuleList
	}
	if head == 0 {
		return nil, ModuleListSummary{
			Source: FromNothing,
			Error:  ptr("neither the dump header nor the debugger data gives PsLoadedModuleList"),
		}
	}
	walk := guest.WalkKernelModulesNoPdb(dump, base.VirtAddr(head))
	summary := ModuleListSummary{
		Source:   FromPsLoadedModuleList,
		Head:     ptr(head),
		Complete: walk.Complete,
		Error:    walk.Error,
	}
	if len(walk.Modules) == 0 && summary.Error == nil {
		summary.Error = ptr(fmt.Sprintf("PsLoadedModuleList at %#x lists no module", head))
	}
	return walk.Modules, summary
}

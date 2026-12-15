package collect

import (
	"strconv"

	"github.com/jc-lab/go-minidump-parser/analysis/triagereport"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// CollectUser collects the report of a user-mode minidump.
func CollectUser(dump *userdump.UserDump, opts Options) *Report {
	info := dump.Info()
	report := &Report{
		SchemaVersion: SchemaVersion,
		Dump: DumpSummary{
			Kind:  UserDump,
			Arch:  info.Arch,
			Type:  "minidump",
			Flags: ptr(info.Flags),
		},
		Notes: append([]string(nil), info.Notes...),
	}
	if info.TimeDateStamp != 0 {
		if text, ok := base.UnixTimeToISO(uint64(info.TimeDateStamp)); ok {
			report.Dump.Time = ptr(text)
		}
	}
	system := info.System
	report.System = &SystemSummary{
		MajorVersion: system.MajorVersion,
		MinorVersion: system.MinorVersion,
		BuildNumber:  system.BuildNumber,
		ProductType:  uint32(system.ProductType),
		Product:      productName(uint32(system.ProductType)),
		Processors:   ptr(uint32(system.NumberOfProcessors)),
		ServicePack:  system.ServicePack,
		BuildString:  info.BuildString,
	}
	process := info.Process()
	report.Process = &process

	modules := info.ModuleInfos()
	report.Modules = newModules(modules)
	report.ModuleList = ModuleListSummary{Source: FromMinidump, Complete: true}
	for _, m := range info.UnloadedModules {
		report.UnloadedModules = append(report.UnloadedModules, UnloadedModule{
			Name:          m.Name,
			Base:          m.Base,
			Size:          uint64(m.Size),
			TimeDateStamp: ptr(m.TimeDateStamp),
			Checksum:      ptr(m.Checksum),
		})
	}

	walker := &unwind.Walker{
		Arch:    info.Arch,
		Memory:  dump,
		Modules: modules,
		Dynamic: info,
		OnDisk:  opts.OnDisk,
	}

	for i := range info.Threads {
		thread := &info.Threads[i]
		out := Thread{
			ID:            strconv.FormatUint(uint64(thread.Tid), 10),
			Tid:           ptr(thread.Tid),
			Name:          thread.Name,
			CapturedStack: thread.Stack,
			Context:       thread.Context,
			ContextError:  thread.ContextError,
		}
		if thread.Teb != 0 {
			out.Teb = ptr(thread.Teb)
		}
		if thread.Context != nil {
			out.Registers, out.Stack, out.Frames, out.FramesTruncated = walkFrom(walker, thread.Context, opts)
		}
		report.Threads = append(report.Threads, out)
	}

	if e := info.Exception; e != nil {
		exception := &Exception{
			ThreadID:     ptr(e.ThreadID),
			Code:         e.Code,
			Flags:        e.Flags,
			Record:       e.Record,
			Address:      e.Address,
			Parameters:   e.Parameters,
			Context:      e.Context,
			ContextError: e.ContextError,
		}
		if name, ok := e.CodeName(); ok {
			exception.CodeName = ptr(name)
		}
		if e.Context != nil {
			exception.Registers, exception.Stack, exception.Frames, exception.FramesTruncated = walkFrom(walker, e.Context, opts)
		}
		report.Exception = exception
		if index, ok := info.ThreadIndex(e.ThreadID); ok {
			report.FaultingThread = ptr(index)
		}
	}
	report.Triage = triagereport.BuildUser(triagereport.UserInput{
		Info:     info,
		Walker:   walker,
		Memory:   dump,
		Modules:  modules,
		Warnings: append([]string(nil), report.Notes...),
	})
	if report.Triage != nil {
		report.Triage.Modules = nil
	}
	return report
}

// productName names a VER_NT_* product type.
func productName(productType uint32) *string {
	switch productType {
	case 1:
		return ptr("workstation")
	case 2:
		return ptr("domain controller")
	case 3:
		return ptr("server")
	}
	return nil
}

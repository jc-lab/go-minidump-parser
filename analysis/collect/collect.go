package collect

import (
	"fmt"
	"strings"

	"github.com/jc-lab/go-minidump-parser/analysis/triagereport"
	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/backend/debuggerdata"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/bugchecks"
	"github.com/jc-lab/go-minidump-parser/nt/dmp"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
	"github.com/jc-lab/go-minidump-parser/nt/unwind"
	"github.com/jc-lab/go-minidump-parser/nt/userdump"
)

// Collecting what a dump says without PDBs, as one JSON-ready report.
//
// This is not a port of an ntoseye file: ntoseye answers these questions
// through a Session (`analyze -v`, `lm`, `k`, `.exr`, `r`), with PDBs. The
// report keeps what a later step needs to restore symbols where the PDBs
// are: every module's PDB identity (CodeView), each thread's raw CONTEXT and
// raw stack bytes, and frames as module + RVA.

// SchemaVersion is the version of the Report layout. It changes when a
// field changes meaning or is removed; added fields do not change it.
const SchemaVersion = 1

// DefaultStackBytes is how many bytes of each thread's stack, from its stack
// pointer up, a report keeps when Options.StackBytes is 0.
const DefaultStackBytes = 64 * 1024

// DefaultFrameLimit is how many frames a walk takes when Options.FrameLimit
// is 0: ntoseye's TRIAGE_BACKTRACE_LIMIT.
const DefaultFrameLimit = 64

// Options tune a collection. The zero value is the defaults.
type Options struct {
	// StackBytes is how many bytes of raw stack to keep per thread, from
	// its stack pointer up; 0 is DefaultStackBytes, negative keeps none.
	StackBytes int
	// FrameLimit is the most frames a walk takes; 0 is DefaultFrameLimit.
	FrameLimit int
	// OnDisk, when set, gives a module's complete on-disk image to the
	// unwinder (see unwind.OnDiskImageFunc).
	OnDisk unwind.OnDiskImageFunc
}

func (o Options) stackBytes() int {
	switch {
	case o.StackBytes == 0:
		return DefaultStackBytes
	case o.StackBytes < 0:
		return 0
	}
	return o.StackBytes
}

func (o Options) frameLimit() int {
	if o.FrameLimit <= 0 {
		return DefaultFrameLimit
	}
	return o.FrameLimit
}

// DumpKind is which kind of dump a report comes from.
type DumpKind string

const (
	// UserDump is a user-mode minidump (MDMP).
	UserDump DumpKind = "user"
	// KernelDump is a kernel crash dump (PAGEDU64): full, kernel, bitmap
	// or triage.
	KernelDump DumpKind = "kernel"
)

// Report is everything collected from one dump.
type Report struct {
	SchemaVersion int         `json:"schema_version"`
	Dump          DumpSummary `json:"dump"`
	// System is the machine and Windows version the dump records.
	System *SystemSummary `json:"system"`
	// Process is the captured process (user dumps).
	Process *userdump.UserProcessInfo `json:"process"`
	// Exception is the exception the dump was written for, if any.
	Exception *Exception `json:"exception"`
	// Bugcheck is the stop code and what its parameters mean (kernel
	// dumps).
	Bugcheck *bugchecks.BugcheckAnalysis `json:"bugcheck"`
	// DebuggerData is where the kernel's KDDEBUGGER_DATA64 was found
	// (kernel dumps), nil when it was not.
	DebuggerData *DebuggerDataSummary `json:"debugger_data"`
	// Modules are the loaded modules with their PDB identity
	// (codeview.symbol_server_key) where the dump holds it, and their image
	// identity (image_key) for fetching the image where it does not.
	Modules []Module `json:"modules"`
	// ModuleList says where Modules came from and whether it is whole.
	ModuleList ModuleListSummary `json:"module_list"`
	// UnloadedModules are the modules (drivers) unloaded recently.
	UnloadedModules []UnloadedModule `json:"unloaded_modules"`
	// Threads are a user dump's threads, or a kernel dump's processors.
	Threads []Thread `json:"threads"`
	// TriageCallStack is the call stack a triage dump captured, from
	// TRIAGE_DUMP64.TopOfStack up. It need not start at the faulting
	// processor's stack pointer: on a bugcheck with a trap frame it is the
	// stack the fault ran on, above KeBugCheckEx's frame.
	TriageCallStack *RawStack `json:"triage_call_stack"`
	// FaultingThread is the index in Threads of the thread that raised
	// the exception, or the processor that bugchecked; nil when unknown.
	FaultingThread *int `json:"faulting_thread"`
	// Triage is the PDB-free part of ntoseye's `analyze -v` report
	// (analysis/triagereport): failure signature and bucket, culprit,
	// exception decoding, verifier, WHEA and blackbox findings. Its
	// modules are left out: they are Modules.
	Triage *triagereport.TriageReport `json:"triage"`
	// Notes are what could not be read or was cut short, and why.
	Notes []string `json:"notes"`
}

// DumpSummary is what kind of dump a report comes from.
type DumpSummary struct {
	Kind DumpKind  `json:"kind"`
	Arch arch.Arch `json:"arch"`
	// Type is the kernel dump type (dmp.DumpType's name: Full, Triage,
	// Bmp, ...) or "minidump".
	Type string `json:"type"`
	// Flags are a minidump's MINIDUMP_TYPE flags.
	Flags *uint64 `json:"flags"`
	// Time is when the dump was written, ISO 8601 UTC, when it says.
	Time *string `json:"time"`
	// TriageSignatureValid and TriageOverflowed describe a triage dump's
	// integrity; nil otherwise.
	TriageSignatureValid *bool `json:"triage_signature_valid"`
	TriageOverflowed     *bool `json:"triage_overflowed"`
}

// SystemSummary is the system a dump comes from.
type SystemSummary struct {
	MajorVersion uint32  `json:"major_version"`
	MinorVersion uint32  `json:"minor_version"`
	BuildNumber  uint32  `json:"build_number"`
	ProductType  uint32  `json:"product_type"`
	Product      *string `json:"product"`
	Processors   *uint32 `json:"processors"`
	ServicePack  *string `json:"service_pack"`
	BuildString  *string `json:"build_string"`
	// UpTimeSeconds is the system uptime at the dump (kernel dumps).
	UpTimeSeconds *uint64 `json:"up_time_seconds"`
}

// DebuggerDataSummary is the located KDDEBUGGER_DATA64.
type DebuggerDataSummary struct {
	// Address is where the block is in the kernel.
	Address uint64 `json:"address"`
	// Source is where it was read: "dump header" (the block in memory, at
	// the header's address) or "triage dump copy" (the copy a triage dump
	// embeds, as it does not capture the block itself).
	Source             debuggerdata.MetadataSource `json:"source"`
	KernBase           uint64                      `json:"kern_base"`
	PsLoadedModuleList uint64                      `json:"ps_loaded_module_list"`
	KiProcessorBlock   uint64                      `json:"ki_processor_block"`
	// Complete is false when the block is shorter than this module
	// decodes (an older Windows).
	Complete bool `json:"complete"`
}

// ModuleListSource names where a report's module list came from.
type ModuleListSource string

const (
	// FromMinidump is a minidump's ModuleListStream.
	FromMinidump ModuleListSource = "minidump"
	// FromTriageDriverList is a triage dump's driver list.
	FromTriageDriverList ModuleListSource = "triage_driver_list"
	// FromPsLoadedModuleList is a walk of the kernel's loader list.
	FromPsLoadedModuleList ModuleListSource = "ps_loaded_module_list"
	// FromNothing is no module list at all.
	FromNothing ModuleListSource = "none"
)

// ModuleListSummary is where Report.Modules came from.
type ModuleListSummary struct {
	Source ModuleListSource `json:"source"`
	// Head is the PsLoadedModuleList address walked.
	Head *uint64 `json:"head"`
	// Complete is false when the walk stopped early (Error says why).
	Complete bool    `json:"complete"`
	Error    *string `json:"error"`
}

// Module is a loaded module and the keys a symbol store files its image
// and PDB under.
type Module struct {
	guest.ModuleInfo
	// ImageFile is the image's file name (the last component of Name),
	// as a symbol store names it.
	ImageFile string `json:"image_file"`
	// ImageKey is the symbol-store key of the image (TimeDateStamp and
	// SizeOfImage, see pe.ImageKey); nil when the timestamp is unknown.
	// A triage dump holds no image headers, so no CodeView: the image
	// fetched by this key gives it.
	ImageKey *string `json:"image_key"`
}

func newModules(modules []guest.ModuleInfo) []Module {
	out := make([]Module, len(modules))
	for i, m := range modules {
		out[i] = Module{ModuleInfo: m, ImageFile: imageFileName(m)}
		if m.TimeDateStamp != nil && *m.TimeDateStamp != 0 && m.Size != 0 {
			out[i].ImageKey = ptr(pe.ImageKey(*m.TimeDateStamp, m.Size))
		}
	}
	return out
}

func imageFileName(m guest.ModuleInfo) string {
	name := m.Name
	if m.Path != nil && *m.Path != "" {
		name = *m.Path
	}
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// UnloadedModule is a module unloaded before the dump.
type UnloadedModule struct {
	Name string `json:"name"`
	Base uint64 `json:"base"`
	Size uint64 `json:"size"`
	// TimeDateStamp and Checksum are a minidump's; nil for a kernel dump,
	// which records neither.
	TimeDateStamp *uint32 `json:"timestamp"`
	Checksum      *uint32 `json:"checksum"`
}

// Exception is the exception a dump was written for.
type Exception struct {
	// ThreadID is the thread that raised it (user dumps).
	ThreadID   *uint32  `json:"thread_id"`
	Code       uint32   `json:"code"`
	CodeName   *string  `json:"code_name"`
	Flags      uint32   `json:"flags"`
	Record     uint64   `json:"record"`
	Address    uint64   `json:"address"`
	Parameters []uint64 `json:"parameters"`
	// Context is the raw CONTEXT at the exception (user dumps); nil when
	// unusable, and ContextError says why.
	Context      []byte            `json:"context"`
	ContextError *string           `json:"context_error"`
	Registers    map[string]uint64 `json:"registers"`
	// Stack and Frames are the walk from Context.
	Stack           *RawStack           `json:"stack"`
	Frames          []unwind.StackFrame `json:"frames"`
	FramesTruncated int                 `json:"frames_truncated"`
}

// Thread is a user dump's thread or a kernel dump's processor.
type Thread struct {
	// ID is the thread id (user) or the processor's ntoseye thread id
	// (p1.1 for processor 0).
	ID        string  `json:"id"`
	Tid       *uint32 `json:"tid"`
	Processor *int    `json:"processor"`
	Name      *string `json:"name"`
	Teb       *uint64 `json:"teb"`
	// KThread is the _KTHREAD running on the processor (kernel dumps).
	KThread *uint64 `json:"kthread"`
	// Context is the raw CONTEXT record (base64 in JSON); nil when there is
	// none, and ContextError says why.
	Context      []byte            `json:"context"`
	ContextError *string           `json:"context_error"`
	Registers    map[string]uint64 `json:"registers"`
	// CapturedStack is the stack range a minidump captured for the
	// thread.
	CapturedStack   *userdump.CapturedStack `json:"captured_stack"`
	Stack           *RawStack               `json:"stack"`
	Frames          []unwind.StackFrame     `json:"frames"`
	FramesTruncated int                     `json:"frames_truncated"`
}

// RawStack is raw stack memory from a thread's stack pointer up, kept so
// that a symbolizer with PDBs can walk it again.
type RawStack struct {
	Address uint64 `json:"address"`
	// Bytes are the bytes read (base64 in JSON); fewer than asked when an
	// unreadable page came first.
	Bytes []byte `json:"bytes"`
}

// CollectFile opens the dump at path, a minidump or a kernel dump, and
// collects its report.
func CollectFile(path string, opts Options) (*Report, error) {
	isMinidump, err := userdump.FileIsMinidump(path)
	if err != nil {
		return nil, err
	}
	if isMinidump {
		dump, err := userdump.Open(path)
		if err != nil {
			return nil, err
		}
		defer dump.Close()
		return CollectUser(dump, opts), nil
	}
	dump, err := dmp.Open(path)
	if err != nil {
		return nil, err
	}
	defer dump.Close()
	return CollectKernel(dump, opts), nil
}

// CollectBytes is CollectFile for a dump held in memory.
func CollectBytes(data []byte, opts Options) (*Report, error) {
	if userdump.IsMinidump(data) {
		dump, err := userdump.FromBytes(data)
		if err != nil {
			return nil, err
		}
		return CollectUser(dump, opts), nil
	}
	dump, err := dmp.OpenBytes(data)
	if err != nil {
		return nil, err
	}
	return CollectKernel(dump, opts), nil
}

// readStack reads up to limit bytes from sp, a page at a time, stopping at
// the first page memory cannot give.
func readStack(memory base.MemoryReader, sp uint64, limit int) *RawStack {
	if limit <= 0 || sp == 0 {
		return nil
	}
	out := make([]byte, 0, limit)
	address := sp
	for len(out) < limit {
		chunk := int(base.PageSize - address%base.PageSize)
		chunk = min(chunk, limit-len(out))
		buf := make([]byte, chunk)
		if memory.ReadVirtual(base.VirtAddr(address), buf) != nil {
			break
		}
		out = append(out, buf...)
		address += uint64(chunk)
	}
	if len(out) == 0 {
		return nil
	}
	return &RawStack{Address: sp, Bytes: out}
}

// contextRecord is the CONTEXT part of a register buffer.
func contextRecord(a arch.Arch, registers []byte) []byte {
	if size := a.ContextSize(); len(registers) > size {
		return registers[:size]
	}
	return registers
}

// walkFrom fills a thread's registers, raw stack and frames from its raw
// CONTEXT.
func walkFrom(walker *unwind.Walker, context []byte, opts Options) (map[string]uint64, *RawStack, []unwind.StackFrame, int) {
	registers := walker.Arch.ContextRegisters(context)
	stack := readStack(walker.Memory, registers[walker.Arch.SpRegister()], opts.stackBytes())
	trace := walker.StackTraceFromContext(context, opts.frameLimit()).StackTrace()
	return registers, stack, trace.Frames, trace.Truncated
}

func ptr[T any](v T) *T { return &v }

func errorText(err error) *string {
	if err == nil {
		return nil
	}
	return ptr(err.Error())
}

func notef(notes *[]string, format string, args ...any) {
	*notes = append(*notes, fmt.Sprintf(format, args...))
}

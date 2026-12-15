// Package userdump reads Windows user-mode minidumps (MDMP), as
// MiniDumpWriteDump, Windows Error Reporting, Task Manager, and procdump
// write them: one process's threads, modules, and the parts of its address
// space the dump captured. Ported from ntoseye's src/nt/userdump.rs and
// src/nt/userdump/{parse,write}.rs.
//
// A user dump has no kernel, no physical memory, and no page tables. Its
// memory is a set of captured virtual ranges, served directly (see
// UserDump.ReadVirtual); a target built over it lists the dump's own
// modules and threads rather than discovering a kernel.
package userdump

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/jc-lab/go-minidump-parser/arch"
	"github.com/jc-lab/go-minidump-parser/base"
	"github.com/jc-lab/go-minidump-parser/nt/guest"
	"github.com/jc-lab/go-minidump-parser/nt/pe"
	"github.com/jc-lab/go-minidump-parser/nt/target/mm"
	"github.com/jc-lab/go-minidump-parser/nt/target/usermode"
)

// UserSystemInfo is SystemInfoStream: the machine and Windows version the
// process ran on.
type UserSystemInfo struct {
	ProcessorLevel     uint16 `json:"processor_level"`
	ProcessorRevision  uint16 `json:"processor_revision"`
	NumberOfProcessors uint8  `json:"number_of_processors"`
	// ProductType is VER_NT_WORKSTATION (1), VER_NT_DOMAIN_CONTROLLER (2),
	// VER_NT_SERVER (3).
	ProductType  uint8  `json:"product_type"`
	MajorVersion uint32 `json:"major_version"`
	MinorVersion uint32 `json:"minor_version"`
	BuildNumber  uint32 `json:"build_number"`
	// ServicePack is the service-pack string (CSDVersionRva), when one is
	// recorded.
	ServicePack *string `json:"service_pack"`
}

// UserProcessInfo is the process a user-mode minidump captured
// (dbg.user_dump.process).
type UserProcessInfo struct {
	// Pid is the process id, when the dump records it.
	Pid *uint32 `json:"pid"`
	// Name is the executable's file name, from the first module the dump
	// lists.
	Name *string `json:"name"`
}

// UserThreadTimes is what the dump's thread-info stream
// (ThreadInfoListStream) records of a thread: what the kernel knew of it.
type UserThreadTimes struct {
	// ExitStatus is the thread's exit status.
	ExitStatus uint32 `json:"exit_status"`
	// CreateTime is when the thread started, as a FILETIME.
	CreateTime uint64 `json:"create_time"`
	// ExitTime is when the thread exited, as a FILETIME (0 while it runs).
	ExitTime uint64 `json:"exit_time"`
	// KernelTime is the kernel-mode time the thread had run, in 100 ns units.
	KernelTime uint64 `json:"kernel_time"`
	// UserTime is the user-mode time the thread had run, in 100 ns units.
	UserTime uint64 `json:"user_time"`
	// StartAddress is the thread's start address.
	StartAddress uint64 `json:"start_address"`
	// Affinity is the thread's processor affinity mask.
	Affinity uint64 `json:"affinity"`
}

// CapturedStack is the part of a thread's stack that a dump captured.
type CapturedStack struct {
	Start uint64 `json:"start"`
	// Size is its size in bytes.
	Size uint64 `json:"size"`
}

// UserThreadInfo is a thread of the captured process (MINIDUMP_THREAD),
// with what the thread-info and thread-name streams add, matched by thread
// id.
type UserThreadInfo struct {
	// Tid is the thread id.
	Tid           uint32 `json:"tid"`
	SuspendCount  uint32 `json:"suspend_count"`
	PriorityClass uint32 `json:"priority_class"`
	Priority      uint32 `json:"priority"`
	// Teb is the _TEB address, 0 when the dump records none.
	Teb uint64 `json:"teb"`
	// Stack is the captured stack, nil when the dump holds none of it.
	Stack *CapturedStack `json:"stack"`
	// Context is the thread's raw CONTEXT at the dump; nil when it is
	// unusable, and ContextError says why.
	Context []byte `json:"-"`
	// ContextError is why the thread's recorded context is unusable, nil
	// when it is usable.
	ContextError *string `json:"context_error"`
	// Name is the thread's description (SetThreadDescription), when the
	// dump records one.
	Name *string `json:"name"`
	// Times is what the dump's thread-info stream records of the thread,
	// when it has one.
	Times *UserThreadTimes `json:"times"`
}

// UserModuleVersion is the file and product version of a module's
// VS_FIXEDFILEINFO, as a.b.c.d.
type UserModuleVersion struct {
	File    string `json:"file"`
	Product string `json:"product"`
}

// UserModule is a loaded module (MINIDUMP_MODULE).
type UserModule struct {
	Base          uint64 `json:"base"`
	Size          uint32 `json:"size"`
	Checksum      uint32 `json:"checksum"`
	TimeDateStamp uint32 `json:"time_date_stamp"`
	// Path is the full path the loader recorded.
	Path string `json:"path"`
	// Version is the file and product version from the module's
	// VS_FIXEDFILEINFO.
	Version *UserModuleVersion `json:"version"`
	// CodeView is the module's CodeView record, which names its PDB whether
	// or not the image's own pages are in the dump.
	CodeView *pe.CodeView `json:"codeview"`
}

// UnloadedModule is a module the process had unloaded
// (UnloadedModuleListStream).
type UnloadedModule struct {
	Base          uint64 `json:"base"`
	Size          uint32 `json:"size"`
	Checksum      uint32 `json:"checksum"`
	TimeDateStamp uint32 `json:"time_date_stamp"`
	Name          string `json:"name"`
}

// UserException is the exception a user-mode minidump was written for
// (ExceptionStream).
type UserException struct {
	// ThreadID is the thread that raised it.
	ThreadID uint32 `json:"thread_id"`
	// Code is the exception code (an NTSTATUS, or an application's own
	// code).
	Code  uint32 `json:"code"`
	Flags uint32 `json:"flags"`
	// Record is the address of a chained EXCEPTION_RECORD, 0 for none.
	Record uint64 `json:"record"`
	// Address is where the exception was raised.
	Address    uint64   `json:"address"`
	Parameters []uint64 `json:"parameters"`
	// Context is the raw CONTEXT at the exception; nil when it is unusable,
	// and ContextError says why. It is stored in the dump file, not in the
	// process's memory.
	Context []byte `json:"-"`
	// ContextError is why the exception's CONTEXT is unusable, nil when it
	// is usable.
	ContextError *string `json:"context_error"`
}

// CodeName is the NTSTATUS name of Code, when it is one this module knows.
func (e *UserException) CodeName() (string, bool) {
	return base.NtstatusName(e.Code)
}

// ProcessCPUTimes is the user-mode and kernel-mode time a process had run,
// in seconds.
type ProcessCPUTimes struct {
	User   uint32 `json:"user"`
	Kernel uint32 `json:"kernel"`
}

// UserDumpInfo is what a user dump records besides its memory.
type UserDumpInfo struct {
	// TimeDateStamp is MINIDUMP_HEADER.TimeDateStamp: when the dump was
	// written, in seconds since 1970 (UTC).
	TimeDateStamp uint32 `json:"time_date_stamp"`
	// Flags are the MINIDUMP_TYPE flags the dump was written with.
	Flags     uint64         `json:"flags"`
	Arch      arch.Arch      `json:"arch"`
	System    UserSystemInfo `json:"system"`
	ProcessID *uint32        `json:"process_id"`
	// ProcessCreateTime is process creation, in seconds since 1970 (UTC).
	ProcessCreateTime *uint32 `json:"process_create_time"`
	// ProcessCPUTimes is the user-mode and kernel-mode time the process had
	// run, in seconds.
	ProcessCPUTimes *ProcessCPUTimes `json:"process_cpu_times"`
	// TimeZone is the time zone the system was in when the dump was
	// written.
	TimeZone *UserTimeZone `json:"time_zone"`
	// BuildString is MINIDUMP_MISC_INFO_4.BuildString.
	BuildString     *string          `json:"build_string"`
	Threads         []UserThreadInfo `json:"threads"`
	Modules         []UserModule     `json:"modules"`
	UnloadedModules []UnloadedModule `json:"unloaded_modules"`
	Exception       *UserException   `json:"exception"`
	// Handles is HandleDataStream, nil when the dump has none (non-nil and
	// empty when it has one that lists none).
	Handles []UserHandle `json:"handles"`
	// Regions is MemoryInfoListStream, sorted by base, nil when the dump has
	// none (non-nil and empty when it has one that lists none).
	Regions []MemoryRegion `json:"regions"`
	// FunctionTables is FunctionTableStream: the dynamic function tables
	// (code no module holds, such as JIT-compiled code) the process had
	// registered.
	FunctionTables []FunctionTable `json:"function_tables"`
	// Notes is what was dropped or cut short while parsing, and why.
	Notes []string `json:"notes"`
}

// UserTimeZone is MINIDUMP_MISC_INFO_3.TimeZone, with TimeZoneId choosing
// the bias in effect when the dump was written.
type UserTimeZone struct {
	// Bias is minutes to add to local time to get UTC, daylight saving
	// included when it was in effect.
	Bias int32 `json:"bias"`
	// Name is the zone's name for the period in effect (StandardName or
	// DaylightName).
	Name string `json:"name"`
}

// UserHandle is a handle the process held (MINIDUMP_HANDLE_DESCRIPTOR or
// MINIDUMP_HANDLE_DESCRIPTOR_2), as the dump records it. The dump names no
// object address.
type UserHandle struct {
	Handle     uint64  `json:"handle"`
	TypeName   *string `json:"type_name"`
	ObjectName *string `json:"object_name"`
	// Attributes are the OBJ_* attribute flags.
	Attributes    uint32 `json:"attributes"`
	GrantedAccess uint32 `json:"granted_access"`
	HandleCount   uint32 `json:"handle_count"`
	PointerCount  uint32 `json:"pointer_count"`
	// ObjectInfo is what Windows reported of the object when the dump was
	// written: a MINIDUMP_HANDLE_DESCRIPTOR_2's object information, for the
	// types it records any for. nil when the dump records none.
	ObjectInfo *HandleObjectInfo `json:"object_info"`
}

// AttributeNames is Attributes as OBJ_* names.
func (h *UserHandle) AttributeNames() []string {
	return usermode.HandleAttributeNames(h.Attributes)
}

// Kinds of HandleObjectInfo: the snake_case names of ntoseye's
// HandleObjectInfo variants.
const (
	HandleObjectThread    = "thread"
	HandleObjectProcess   = "process"
	HandleObjectEvent     = "event"
	HandleObjectMutant    = "mutant"
	HandleObjectSemaphore = "semaphore"
	HandleObjectSection   = "section"
	HandleObjectOther     = "other"
)

// HandleObjectInfo is a handle's object, as the information class
// NtQueryInformationThread, NtQueryEvent and the like return for its type
// reported it.
//
// ntoseye's HandleObjectInfo is an enum with one variant per object type.
// Here it is a struct whose Kind names the variant (HandleObject*) and
// whose field of that name is the only non-nil one; JSON shows Kind and
// that field alone.
type HandleObjectInfo struct {
	Kind      string               `json:"kind"`
	Thread    *HandleThreadInfo    `json:"thread,omitempty"`
	Process   *HandleProcessInfo   `json:"process,omitempty"`
	Event     *HandleEventInfo     `json:"event,omitempty"`
	Mutant    *HandleMutantInfo    `json:"mutant,omitempty"`
	Semaphore *HandleSemaphoreInfo `json:"semaphore,omitempty"`
	Section   *HandleSectionInfo   `json:"section,omitempty"`
	// Other is a kind of information this module does not decode.
	Other *HandleOtherInfo `json:"other,omitempty"`
}

// HandleThreadInfo is a thread (THREAD_BASIC_INFORMATION).
type HandleThreadInfo struct {
	// ExitStatus is STATUS_PENDING (0x103) while the thread runs.
	ExitStatus   uint32 `json:"exit_status"`
	Teb          uint64 `json:"teb"`
	ProcessID    uint64 `json:"process_id"`
	ThreadID     uint64 `json:"thread_id"`
	Affinity     uint64 `json:"affinity"`
	Priority     int32  `json:"priority"`
	BasePriority int32  `json:"base_priority"`
}

// HandleProcessInfo is a process (PROCESS_BASIC_INFORMATION).
type HandleProcessInfo struct {
	// ExitStatus is STATUS_PENDING (0x103) while the process runs.
	ExitStatus      uint32 `json:"exit_status"`
	Peb             uint64 `json:"peb"`
	Affinity        uint64 `json:"affinity"`
	BasePriority    int32  `json:"base_priority"`
	ProcessID       uint64 `json:"process_id"`
	ParentProcessID uint64 `json:"parent_process_id"`
}

// HandleEventInfo is an event (EVENT_BASIC_INFORMATION).
type HandleEventInfo struct {
	// ManualReset is a notification event, which stays set until reset;
	// otherwise a synchronization event, which a satisfied wait resets.
	ManualReset bool `json:"manual_reset"`
	Signaled    bool `json:"signaled"`
}

// HandleMutantInfo is a mutant (MUTANT_BASIC_INFORMATION, and
// MUTANT_OWNER_INFORMATION when the dump records the owner).
type HandleMutantInfo struct {
	// CurrentCount is 1 when free; 0 or less when owned, by recursion depth.
	CurrentCount  int32 `json:"current_count"`
	OwnedByCaller bool  `json:"owned_by_caller"`
	Abandoned     bool  `json:"abandoned"`
	// OwnerProcessID and OwnerThreadID are the owning thread's process and
	// thread IDs, zero when free.
	OwnerProcessID *uint64 `json:"owner_process_id"`
	OwnerThreadID  *uint64 `json:"owner_thread_id"`
}

// HandleSemaphoreInfo is a semaphore (SEMAPHORE_BASIC_INFORMATION).
type HandleSemaphoreInfo struct {
	CurrentCount int32 `json:"current_count"`
	MaximumCount int32 `json:"maximum_count"`
}

// HandleSectionInfo is a section (SECTION_BASIC_INFORMATION).
type HandleSectionInfo struct {
	// BaseAddress is the base of a based section; 0 otherwise.
	BaseAddress uint64 `json:"base_address"`
	// Attributes are the SEC_* allocation attributes.
	Attributes  uint32 `json:"attributes"`
	MaximumSize uint64 `json:"maximum_size"`
}

// HandleOtherInfo is object information of a kind this module does not
// decode (MINIDUMP_HANDLE_OBJECT_INFORMATION_TYPE).
type HandleOtherInfo struct {
	Kind uint32 `json:"kind"`
	// Size is its size in bytes.
	Size uint32 `json:"size"`
}

// MemoryRegion is MINIDUMP_MEMORY_INFO: one region of the address space,
// as VirtualQueryEx reported it.
type MemoryRegion struct {
	Base              uint64 `json:"base"`
	AllocationBase    uint64 `json:"allocation_base"`
	AllocationProtect uint32 `json:"allocation_protect"`
	Size              uint64 `json:"size"`
	// State is MEM_COMMIT, MEM_RESERVE, or MEM_FREE.
	State   uint32 `json:"state"`
	Protect uint32 `json:"protect"`
	// Kind is MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, or 0 for a free region.
	Kind uint32 `json:"kind"`
}

// AllocationProtectName is AllocationProtect as PAGE_* names.
func (r *MemoryRegion) AllocationProtectName() string {
	return mm.PageProtectionName(r.AllocationProtect)
}

// StateName is MEM_COMMIT, MEM_RESERVE, or MEM_FREE.
func (r *MemoryRegion) StateName() string { return mm.MemoryStateName(r.State) }

// ProtectName is Protect as PAGE_* names; empty for a free or reserved
// region.
func (r *MemoryRegion) ProtectName() string { return mm.PageProtectionName(r.Protect) }

// KindName is MEM_IMAGE, MEM_MAPPED, or MEM_PRIVATE; empty for a free
// region.
func (r *MemoryRegion) KindName() string { return mm.MemoryTypeName(r.Kind) }

// FunctionTable is a dynamic function table
// (MINIDUMP_FUNCTION_TABLE_DESCRIPTOR): the unwind entries for code at
// Minimum..Maximum, relative to Base. The entries' unwind data is in
// process memory, not in the stream.
type FunctionTable struct {
	Minimum uint64 `json:"minimum"`
	Maximum uint64 `json:"maximum"`
	Base    uint64 `json:"base"`
	// Entries are sorted by Begin.
	Entries []DynamicFunction `json:"entries"`
}

// DynamicFunction is a RUNTIME_FUNCTION of a dynamic function table:
// offsets from the table's base.
type DynamicFunction struct {
	Begin      uint32 `json:"begin"`
	End        uint32 `json:"end"`
	UnwindData uint32 `json:"unwind_data"`
}

// MemoryRange is a captured range of process memory and where its bytes
// are in the file.
type MemoryRange struct {
	Start  uint64 `json:"start"`
	Length uint64 `json:"length"`
	Offset uint64 `json:"offset"`
}

// FileName is the image's file name, the last component of its path.
func (m *UserModule) FileName() string {
	if i := strings.LastIndexAny(m.Path, `\/`); i >= 0 {
		return m.Path[i+1:]
	}
	return m.Path
}

// ToModuleInfo is the module as the target lists it: named by its file
// name, with its path, timestamp, checksum, version, and CodeView record.
func (m *UserModule) ToModuleInfo() guest.ModuleInfo {
	info := guest.NewModuleInfo(m.FileName(), base.VirtAddr(m.Base), m.Size).
		WithTimeDateStamp(m.TimeDateStamp).
		WithChecksum(m.Checksum)
	path := m.Path
	info.Path = &path
	if m.Version != nil {
		info = info.WithVersionInfo(m.Version.File, m.Version.Product)
	}
	if m.CodeView != nil {
		codeview := *m.CodeView
		info.CodeView = &codeview
	}
	return info
}

// ProcessName is the process's image name, from the first module the dump
// lists (the executable).
func (d *UserDumpInfo) ProcessName() (string, bool) {
	if len(d.Modules) == 0 {
		return "", false
	}
	return d.Modules[0].FileName(), true
}

// Process is the captured process, as far as the dump records it.
func (d *UserDumpInfo) Process() UserProcessInfo {
	out := UserProcessInfo{}
	if d.ProcessID != nil {
		pid := *d.ProcessID
		out.Pid = &pid
	}
	if name, ok := d.ProcessName(); ok {
		out.Name = &name
	}
	return out
}

// ProcessLabel is "charmap.exe (PID 1234)", as far as the dump records it.
func (d *UserDumpInfo) ProcessLabel() string {
	name, ok := d.ProcessName()
	if !ok {
		name = "process"
	}
	if d.ProcessID != nil {
		return fmt.Sprintf("%s (PID %d)", name, *d.ProcessID)
	}
	return name
}

// Thread is the thread tid, nil when the dump lists none.
func (d *UserDumpInfo) Thread(tid uint32) *UserThreadInfo {
	for i := range d.Threads {
		if d.Threads[i].Tid == tid {
			return &d.Threads[i]
		}
	}
	return nil
}

// DynamicFunction is the dynamic function covering address, with the base
// of its table: what unwinds code no module holds.
func (d *UserDumpInfo) DynamicFunction(address uint64) (uint64, DynamicFunction, bool) {
	for _, table := range d.FunctionTables {
		if address < table.Minimum || address >= table.Maximum {
			continue
		}
		if address < table.Base || address-table.Base > 0xffff_ffff {
			continue
		}
		offset := uint32(address - table.Base)
		index := sort.Search(len(table.Entries), func(i int) bool { return table.Entries[i].Begin > offset })
		if index == 0 {
			continue
		}
		entry := table.Entries[index-1]
		if offset < entry.End {
			return table.Base, entry, true
		}
	}
	return 0, DynamicFunction{}, false
}

// Region is the region of the memory-info list holding address, nil when
// none does.
func (d *UserDumpInfo) Region(address uint64) *MemoryRegion {
	regions := d.Regions
	index := sort.Search(len(regions), func(i int) bool { return regions[i].Base > address })
	if index == 0 {
		return nil
	}
	region := &regions[index-1]
	if address-region.Base < region.Size {
		return region
	}
	return nil
}

// ThreadIndex is the index ~ lists tid at.
func (d *UserDumpInfo) ThreadIndex(tid uint32) (int, bool) {
	for i := range d.Threads {
		if d.Threads[i].Tid == tid {
			return i, true
		}
	}
	return 0, false
}

// ModuleInfos are the modules as the target lists them.
func (d *UserDumpInfo) ModuleInfos() []guest.ModuleInfo {
	infos := make([]guest.ModuleInfo, 0, len(d.Modules))
	for i := range d.Modules {
		infos = append(infos, d.Modules[i].ToModuleInfo())
	}
	return infos
}

// BackendThreadID is the backend's id for thread tid: <pid>.<tid> in hex,
// as WinDbg writes a user-mode thread id.
func (d *UserDumpInfo) BackendThreadID(tid uint32) string {
	if d.ProcessID != nil {
		return fmt.Sprintf("%x.%x", *d.ProcessID, tid)
	}
	return fmt.Sprintf("%x", tid)
}

// parseHexU32 is Rust's u32::from_str_radix(text, 16), which takes one
// leading '+'.
func parseHexU32(text string) (uint32, bool) {
	if len(text) > 1 && text[0] == '+' {
		text = text[1:]
	}
	value, err := strconv.ParseUint(text, 16, 32)
	if err != nil {
		return 0, false
	}
	return uint32(value), true
}

// TidForBackendID is the thread id a backend id names (see
// BackendThreadID), when it names a thread of this dump's process.
func (d *UserDumpInfo) TidForBackendID(id string) (uint32, bool) {
	var pid *uint32
	tidText := id
	if pidText, rest, found := strings.Cut(id, "."); found {
		value, ok := parseHexU32(pidText)
		if !ok {
			return 0, false
		}
		pid = &value
		tidText = rest
	}
	switch {
	case pid == nil && d.ProcessID == nil:
	case pid != nil && d.ProcessID != nil && *pid == *d.ProcessID:
	default:
		return 0, false
	}
	return parseHexU32(tidText)
}

// ThreadForBackendID is the thread a backend id names (see
// BackendThreadID), nil when it names none.
func (d *UserDumpInfo) ThreadForBackendID(id string) *UserThreadInfo {
	tid, ok := d.TidForBackendID(id)
	if !ok {
		return nil
	}
	return d.Thread(tid)
}

// UserDump is a user-mode minidump: the parsed streams and the file holding
// the captured memory.
type UserDump struct {
	data   []byte
	mapped *base.MappedFile
	info   UserDumpInfo
	// memory is disjoint and sorted by start.
	memory []MemoryRange
}

var _ base.MemoryReader = (*UserDump)(nil)

// FileIsMinidump reports whether the file at path starts with the minidump
// signature. A kernel dump (PAGEDU64) or a file shorter than the signature
// is not one.
func FileIsMinidump(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, base.IoError(err)
	}
	defer f.Close()
	var signature [4]byte
	if _, err := io.ReadFull(f, signature[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, base.IoError(err)
	}
	return IsMinidump(signature[:]), nil
}

// Open maps the minidump at path read-only and parses it. Close releases
// the mapping.
func Open(path string) (*UserDump, error) {
	mapped, err := base.MapFile(path)
	if err != nil {
		return nil, err
	}
	dump, err := FromBytes(mapped.Data)
	if err != nil {
		mapped.Close()
		return nil, err
	}
	dump.mapped = mapped
	return dump, nil
}

// FromBytes parses the minidump in data, which the dump reads its memory
// from: data must stay unchanged while the dump is in use.
func FromBytes(data []byte) (*UserDump, error) {
	parsed, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return &UserDump{data: data, info: parsed.Info, memory: parsed.Memory}, nil
}

// Close releases the file mapping Open made; a dump from FromBytes has none.
// The dump must not be read afterwards.
func (d *UserDump) Close() error {
	d.data = nil
	if d.mapped == nil {
		return nil
	}
	mapped := d.mapped
	d.mapped = nil
	return mapped.Close()
}

// Info is what the dump records besides its memory.
func (d *UserDump) Info() *UserDumpInfo { return &d.info }

// MemoryRanges are the captured ranges, disjoint and sorted by start.
func (d *UserDump) MemoryRanges() []MemoryRange { return d.memory }

// rangeContaining is the captured range holding address.
func (d *UserDump) rangeContaining(address uint64) *MemoryRange {
	index := sort.Search(len(d.memory), func(i int) bool { return d.memory[i].Start > address })
	if index == 0 {
		return nil
	}
	r := &d.memory[index-1]
	if address-r.Start < r.Length {
		return r
	}
	return nil
}

// nextRangeAfter is the start of the first captured range above address.
func (d *UserDump) nextRangeAfter(address uint64) *uint64 {
	index := sort.Search(len(d.memory), func(i int) bool { return d.memory[i].Start > address })
	if index == len(d.memory) {
		return nil
	}
	start := d.memory[index].Start
	return &start
}

// ReadVirtual reads process memory at address. A read that reaches memory
// the dump did not capture fails with a base.NotCaptured error, naming the
// first missing address and where captured memory resumes; the bytes before
// the hole are in buf.
func (d *UserDump) ReadVirtual(address base.VirtAddr, buf []byte) error {
	done := 0
	for done < len(buf) {
		at := uint64(address) + uint64(done)
		if at < uint64(address) {
			return base.NotCaptured(uint64(address), nil)
		}
		missing := func() error { return base.NotCaptured(at, d.nextRangeAfter(at)) }
		r := d.rangeContaining(at)
		if r == nil {
			return missing()
		}
		within := at - r.Start
		take := uint64(len(buf) - done)
		if remaining := r.Length - within; remaining < take {
			take = remaining
		}
		start := r.Offset + within
		if start < r.Offset || start > uint64(len(d.data)) || take > uint64(len(d.data))-start {
			return missing()
		}
		copy(buf[done:done+int(take)], d.data[start:start+take])
		done += int(take)
	}
	return nil
}

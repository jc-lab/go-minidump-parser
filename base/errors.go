package base

import "fmt"

// ErrorKind mirrors the variants of ntoseye's base::error::Error that the
// dump, PE, and unwind layers raise.
type ErrorKind int

const (
	KindOther ErrorKind = iota
	KindIo
	KindInvalidArgument
	KindDebugInfo
	KindNotSupported
	KindUnsupportedDump
	KindInvalidDump
	KindUnsupportedArchitecture
	KindRegisterNotFound
	KindRegisterTooWide
	KindBufferNotEnough
	KindInvalidRange
	KindPartialRead
	KindBadVirtualAddress
	KindAddressNotInDump
	KindNotCaptured
	KindBadPhysicalAddress
	KindReadOnlyDump
	KindKernelRequired
	KindNoPhysicalMemory
	KindSymbolNotFound
)

// Error is the error every package of this module returns for a fault it
// classifies. Use errors.Is with the Err* sentinels to test the kind.
type Error struct {
	Kind ErrorKind
	// Msg is the variant's text payload (InvalidDump's reason, ...).
	Msg string
	// Address is the address of an address fault.
	Address uint64
	// Resumes is, for KindNotCaptured, where captured memory starts again;
	// nil when nothing above does.
	Resumes *uint64
	// Size is the byte count of a partial read.
	Size int
	// Err is a wrapped cause (an I/O error).
	Err error
}

func (e *Error) Error() string {
	switch e.Kind {
	case KindIo:
		if e.Err != nil {
			return e.Err.Error()
		}
		return "I/O error: " + e.Msg
	case KindInvalidArgument:
		return "invalid argument: " + e.Msg
	case KindDebugInfo:
		return e.Msg
	case KindNotSupported:
		return "the current backend does not support this"
	case KindUnsupportedDump:
		return "unsupported dump: " + e.Msg
	case KindInvalidDump:
		return "invalid crash dump: " + e.Msg
	case KindUnsupportedArchitecture:
		return "unsupported target architecture: " + e.Msg
	case KindRegisterNotFound:
		return fmt.Sprintf("register '%s' not found", e.Msg)
	case KindRegisterTooWide:
		return fmt.Sprintf("register '%s' is wider than 64 bits (a 128-bit register has '%sl' / '%sh' halves)", e.Msg, e.Msg, e.Msg)
	case KindBufferNotEnough:
		return "data doesn't fit in buffer"
	case KindInvalidRange:
		return "invalid range"
	case KindPartialRead:
		return fmt.Sprintf("partial read: %db", e.Size)
	case KindBadVirtualAddress:
		return fmt.Sprintf("bad virtual address: %#x", e.Address)
	case KindAddressNotInDump:
		return fmt.Sprintf("address %#x is not captured in the triage dump's memory snapshot", e.Address)
	case KindNotCaptured:
		return fmt.Sprintf("address %#x is not in the minidump's captured memory", e.Address)
	case KindBadPhysicalAddress:
		return fmt.Sprintf("bad physical address: %#x", e.Address)
	case KindReadOnlyDump:
		return "crash dump is read-only"
	case KindKernelRequired:
		return "this needs a kernel target; a user-mode target has one process and no kernel"
	case KindNoPhysicalMemory:
		return "a user-mode target reads process memory by virtual address; it has no physical memory or page tables"
	case KindSymbolNotFound:
		return fmt.Sprintf("symbol '%s' not found", e.Msg)
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Msg
}

func (e *Error) Unwrap() error { return e.Err }

// Is matches a sentinel of the same kind: errors.Is(err, ErrInvalidDump).
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.isSentinel() && t.Kind == e.Kind
}

func (e *Error) isSentinel() bool {
	return e.Msg == "" && e.Address == 0 && e.Resumes == nil && e.Size == 0 && e.Err == nil
}

// Sentinels for errors.Is.
var (
	ErrIo                      = &Error{Kind: KindIo}
	ErrInvalidArgument         = &Error{Kind: KindInvalidArgument}
	ErrDebugInfo               = &Error{Kind: KindDebugInfo}
	ErrNotSupported            = &Error{Kind: KindNotSupported}
	ErrUnsupportedDump         = &Error{Kind: KindUnsupportedDump}
	ErrInvalidDump             = &Error{Kind: KindInvalidDump}
	ErrUnsupportedArchitecture = &Error{Kind: KindUnsupportedArchitecture}
	ErrRegisterNotFound        = &Error{Kind: KindRegisterNotFound}
	ErrRegisterTooWide         = &Error{Kind: KindRegisterTooWide}
	ErrBufferNotEnough         = &Error{Kind: KindBufferNotEnough}
	ErrInvalidRange            = &Error{Kind: KindInvalidRange}
	ErrPartialRead             = &Error{Kind: KindPartialRead}
	ErrBadVirtualAddress       = &Error{Kind: KindBadVirtualAddress}
	ErrAddressNotInDump        = &Error{Kind: KindAddressNotInDump}
	ErrNotCaptured             = &Error{Kind: KindNotCaptured}
	ErrBadPhysicalAddress      = &Error{Kind: KindBadPhysicalAddress}
	ErrReadOnlyDump            = &Error{Kind: KindReadOnlyDump}
	ErrKernelRequired          = &Error{Kind: KindKernelRequired}
	ErrNoPhysicalMemory        = &Error{Kind: KindNoPhysicalMemory}
	ErrSymbolNotFound          = &Error{Kind: KindSymbolNotFound}
)

// Constructors, one per variant with a payload.

func IoError(err error) error            { return &Error{Kind: KindIo, Err: err} }
func InvalidArgument(msg string) error   { return &Error{Kind: KindInvalidArgument, Msg: msg} }
func DebugInfo(msg string) error         { return &Error{Kind: KindDebugInfo, Msg: msg} }
func UnsupportedDump(msg string) error   { return &Error{Kind: KindUnsupportedDump, Msg: msg} }
func InvalidDump(msg string) error       { return &Error{Kind: KindInvalidDump, Msg: msg} }
func UnsupportedArch(msg string) error   { return &Error{Kind: KindUnsupportedArchitecture, Msg: msg} }
func RegisterNotFound(name string) error { return &Error{Kind: KindRegisterNotFound, Msg: name} }
func RegisterTooWide(name string) error  { return &Error{Kind: KindRegisterTooWide, Msg: name} }
func PartialRead(n int) error            { return &Error{Kind: KindPartialRead, Size: n} }
func BadVirtualAddress(a uint64) error   { return &Error{Kind: KindBadVirtualAddress, Address: a} }
func AddressNotInDump(a uint64) error    { return &Error{Kind: KindAddressNotInDump, Address: a} }
func BadPhysicalAddress(a uint64) error  { return &Error{Kind: KindBadPhysicalAddress, Address: a} }
func SymbolNotFound(name string) error   { return &Error{Kind: KindSymbolNotFound, Msg: name} }

// NotCaptured is a read of a user-mode minidump's memory that reached
// address, which the dump did not capture; resumes is where captured memory
// starts again, nil when nothing above does.
func NotCaptured(address uint64, resumes *uint64) error {
	return &Error{Kind: KindNotCaptured, Address: address, Resumes: resumes}
}

// Errorf is an unclassified error (KindOther).
func Errorf(format string, args ...any) error {
	return &Error{Kind: KindOther, Msg: fmt.Sprintf(format, args...)}
}

package triagereport

import (
	"encoding/json"
	"fmt"

	"github.com/jc-lab/go-minidump-parser/nt/unwind"
)

// DRIVER_POWER_STATE_FAILURE (0x9F) records.
//
// ntoseye reads what a 0x9F names as stuck (src/nt/target/power.rs: the
// device, its stack, the blocked IRP, the power IRP and worker lists, the
// PnP lock owner) by the kernel's PDB type layouts and walks the stacks of
// the threads involved (src/analysis/triage_report/power.rs). None of that
// reading is ported. What is kept is the part of the record the failure
// signature and the culprit attribution read, so that a PDB-capable step
// can hand its finding to BuildKernel (KernelInput.Power) and get the same
// bucket and culprit ntoseye gives.

// PowerThreadStackLimit is the frames walked of each thread a 0x9F names
// (ntoseye's POWER_THREAD_STACK_LIMIT).
const PowerThreadStackLimit = 16

// PowerFailureDescription is what a 0x9F subtype means, for the subtypes
// Microsoft documents.
func PowerFailureDescription(subtype uint64) (string, bool) {
	switch subtype {
	case 0x1:
		return "a device object was freed with a power request outstanding", true
	case 0x2:
		return "a driver completed a power IRP without calling PoStartNextPowerIrp", true
	case 0x3:
		return "a device blocked a power IRP for too long", true
	case 0x4:
		return "a power transition timed out waiting to synchronize with PnP", true
	case 0x5:
		return "a directed power transition timed out", true
	case 0x6:
		return "a directed power transition callback failed", true
	case 0x500:
		return "a driver completed a power IRP without calling PoStartNextPowerIrp", true
	}
	return "", false
}

// DeviceDriver is a driver, found from one of its device objects or its
// driver object.
type DeviceDriver struct {
	DriverObject uint64 `json:"driver_object"`
	// Name is \Driver\viostor; empty when the driver object has no name.
	Name        string `json:"name"`
	DriverStart uint64 `json:"driver_start"`
	// Module is the loaded module that holds DriverStart, such as
	// viostor.sys.
	Module *string `json:"module"`
}

// Label is the module, else the driver object's name, else its address.
func (d *DeviceDriver) Label() string {
	switch {
	case d.Module != nil && d.Name == "":
		return *d.Module
	case d.Module != nil:
		return fmt.Sprintf("%s (%s)", d.Name, *d.Module)
	case d.Name != "":
		return d.Name
	}
	return fmt.Sprintf("driver object %#x", d.DriverObject)
}

// PowerCulprit is the driver a 0x9F names, the device object that ties it
// to the failure, and why.
type PowerCulprit struct {
	Driver DeviceDriver `json:"driver"`
	// Device is the device object that ties the driver to the failure.
	Device uint64 `json:"device"`
	Reason string `json:"reason"`
}

// PowerFailure is what a DRIVER_POWER_STATE_FAILURE (0x9F) names as stuck,
// by subtype (parameter 1). Reduced from ntoseye's record: the device
// stack, blocked IRP, power IRP list and worker list (all read by PDB
// type layouts) are not ported.
type PowerFailure struct {
	// Subtype is parameter 1.
	Subtype     uint64 `json:"subtype"`
	Description string `json:"description"`
	// Device is the device object the parameters name: the PDO for 0x3 and
	// 0x5, the device for 0x1, 0x2, and 0x500.
	Device *uint64 `json:"device"`
	// PnpLockOwner is, for 0x4, the thread that holds the PnP lock.
	PnpLockOwner *uint64 `json:"pnp_lock_owner"`
	// TimeoutSeconds is, for 0x4, the timeout, in seconds.
	TimeoutSeconds *uint64       `json:"timeout_seconds"`
	Culprit        *PowerCulprit `json:"culprit"`
	// Notes are what could not be read, and why.
	Notes []string `json:"notes"`
}

// PowerThreadRoleKind is why a DRIVER_POWER_STATE_FAILURE names a thread.
type PowerThreadRoleKind string

const (
	// PowerThreadIrpWorker is a power IRP worker thread, passing Irp to
	// Device, or waiting for work when both are 0.
	PowerThreadIrpWorker PowerThreadRoleKind = "irp_worker"
	// PowerThreadPnpLockOwner is the thread that holds the PnP lock (0x4).
	PowerThreadPnpLockOwner PowerThreadRoleKind = "pnp_lock_owner"
)

// PowerThreadRole is why a DRIVER_POWER_STATE_FAILURE names a thread: Kind
// irp_worker (Irp, Device) or pnp_lock_owner. Its JSON form is ntoseye's
// tagged record.
type PowerThreadRole struct {
	Kind   PowerThreadRoleKind
	Irp    uint64
	Device uint64
}

func (r PowerThreadRole) MarshalJSON() ([]byte, error) {
	if r.Kind == PowerThreadIrpWorker {
		return json.Marshal(struct {
			Kind   PowerThreadRoleKind `json:"kind"`
			Irp    uint64              `json:"irp"`
			Device uint64              `json:"device"`
		}{r.Kind, r.Irp, r.Device})
	}
	return json.Marshal(struct {
		Kind PowerThreadRoleKind `json:"kind"`
	}{r.Kind})
}

// PowerFailureThread is a thread that a DRIVER_POWER_STATE_FAILURE names,
// with its stack.
type PowerFailureThread struct {
	Role PowerThreadRole `json:"role"`
	// Thread is the _ETHREAD.
	Thread uint64 `json:"thread"`
	// Stack is the thread's stack; nil when it did not unwind (see
	// StackError).
	Stack *unwind.StackTrace `json:"stack"`
	// StackError is why the stack did not unwind.
	StackError *string `json:"stack_error"`
}

// PowerFailureFinding is what a DRIVER_POWER_STATE_FAILURE (0x9F) names,
// and the stacks of the threads involved.
type PowerFailureFinding struct {
	Failure PowerFailure         `json:"record"`
	Threads []PowerFailureThread `json:"threads"`
}

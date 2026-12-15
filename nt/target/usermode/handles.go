// Package usermode holds helpers for user-mode targets. Ported from
// ntoseye's src/nt/target/usermode/handles.rs (the naming helpers).
package usermode

import "fmt"

// handleAttributes are the handle attribute bits (OBJ_*) as NtQueryObject
// reports them.
var handleAttributes = [...]struct {
	bit  uint32
	name string
}{
	{0x01, "OBJ_PROTECT_CLOSE"},
	{0x02, "OBJ_INHERIT"},
	{0x04, "OBJ_AUDIT_OBJECT_CLOSE"},
	{0x10, "OBJ_PERMANENT"},
	{0x20, "OBJ_EXCLUSIVE"},
}

// HandleAttributeNames are the names of attributes' bits, with any bit
// Windows does not define kept as its value.
func HandleAttributeNames(attributes uint32) []string {
	names := []string{}
	var known uint32
	for _, a := range handleAttributes {
		known |= a.bit
		if attributes&a.bit != 0 {
			names = append(names, a.name)
		}
	}
	if attributes&^known != 0 {
		names = append(names, fmt.Sprintf("%#x", attributes&^known))
	}
	return names
}

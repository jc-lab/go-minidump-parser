package pe

import "testing"

// Not a port: ntoseye has no test of image_key.
func TestImageKeyPadsTheTimestampOnly(t *testing.T) {
	if got := ImageKey(0x0c71_d734, 0xa6d000); got != "0C71D734A6D000" {
		t.Fatalf("ImageKey = %s", got)
	}
}

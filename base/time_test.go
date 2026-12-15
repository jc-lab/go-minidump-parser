package base

import "testing"

func TestFiletimesConvertUpToTheEndOfYear9999(t *testing.T) {
	const last uint64 = 2_650_467_743_999_999_999
	if got, ok := FiletimeToISOPrecise(last); !ok || got != "9999-12-31T23:59:59.9999999Z" {
		t.Errorf("FiletimeToISOPrecise(last) = %q, %v", got, ok)
	}
	if _, ok := FiletimeToISO(last + 1); ok {
		t.Errorf("FiletimeToISO(last+1) should be out of range")
	}
	if got, ok := UnixSecondsToISO(-1, 0); !ok || got != "1969-12-31T23:59:59Z" {
		t.Errorf("UnixSecondsToISO(-1) = %q, %v", got, ok)
	}
}

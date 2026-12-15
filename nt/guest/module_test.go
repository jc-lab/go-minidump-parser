package guest

import "testing"

func TestDeriveShortNameFoldsKernelAndHypervisorImages(t *testing.T) {
	cases := map[string]string{
		"ntoskrnl.exe":                      "nt",
		`\SystemRoot\system32\ntkrnlmp.exe`: "nt",
		"hvix64.exe":                        "hv",
		"MyDriver.SYS":                      "mydriver",
		"noext":                             "noext",
		`C:\Windows\System32\kernel32.dll`:  "kernel32",
		"/usr/lib/libfoo.so":                "libfoo",
	}
	for in, want := range cases {
		if got := DeriveShortName(in); got != want {
			t.Errorf("DeriveShortName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestContainsAddressCoversTheImageOnly(t *testing.T) {
	m := NewModuleInfo("a.dll", 0x1000, 0x2000)
	if !m.ContainsAddress(0x1000) || !m.ContainsAddress(0x2fff) {
		t.Error("an address inside the image was not contained")
	}
	if m.ContainsAddress(0x3000) || m.ContainsAddress(0xfff) {
		t.Error("an address outside the image was contained")
	}
}

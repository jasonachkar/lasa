package windows

import "testing"

func TestEventChannelNamesKeepTheirSlash(t *testing.T) {
	const channels = `SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\`
	want := channels + `Microsoft-Windows-Windows Defender/Operational`
	if got := normalizeRegSubkey(want); got != want {
		t.Errorf("channel key = %q", got)
	}
	if got := normalizeRegSubkey(`SOFTWARE/Microsoft//Windows/`); got != `SOFTWARE\Microsoft\Windows` {
		t.Errorf("ordinary path = %q", got)
	}
}

func TestCipherNamesKeepTheirSlash(t *testing.T) {
	want := `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 40/128`
	if got := normalizeRegSubkey(want); got != want {
		t.Errorf("cipher key = %q", got)
	}
}

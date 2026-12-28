package windows

import "testing"

func TestEventChannelsOnThisMachine(t *testing.T) {
	p := NewNativeProvider()
	if _, err := p.ReadValue(HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Kernel-PnP/Configuration`, "Enabled"); err != nil {
		t.Errorf("channel name containing a slash: %v", err)
	}
	channels, err := p.ListEventChannels()
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[string]uint64{}
	for _, ch := range channels {
		sizes[ch.Name] = ch.MaxSizeBytes
	}
	for _, name := range []string{"Security", "System", "Application"} {
		if sizes[name] == 0 {
			t.Errorf("%s log size not found", name)
		}
	}
}

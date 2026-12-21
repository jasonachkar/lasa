package darwin

import (
	"bytes"
	"testing"
)

func BenchmarkParsePlistXML(b *testing.B) {
	sample := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>com.example.daemon</string>
	<key>ProgramArguments</key>
	<array>
		<string>/Library/Application Support/Example/daemon</string>
		<string>--config</string>
		<string>/Library/Preferences/com.example.daemon.plist</string>
	</array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>StartInterval</key><integer>300</integer>
</dict>
</plist>`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParsePlistDict(sample); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParsePlistBinary(b *testing.B) {
	// Minimal valid bplist00 containing a single empty ASCII string object at offset 8.
	sample := []byte("bplist00\x50\x08\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParsePlist(sample); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkInspectMachOMalformedReject(b *testing.B) {
	sample := make([]byte, 4096)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = InspectMachO(bytes.NewReader(sample), int64(len(sample)))
	}
}

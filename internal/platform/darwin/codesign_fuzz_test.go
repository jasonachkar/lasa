package darwin

import "testing"

func FuzzCMSSignature(f *testing.F) {
	f.Add([]byte("not-cms"), []byte("cd"))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, []byte("directory"))
	f.Fuzz(func(t *testing.T, cms, cd []byte) {
		_ = verifyCMSSignatureOffline(cms, cd)
	})
}

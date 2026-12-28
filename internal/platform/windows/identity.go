package windows

import (
	"encoding/hex"
	"github.com/jasonachkar/lasa/internal/domain"
	"strings"
)

// InstallationID binds local evidence to the Windows installation, without
// exposing a machine GUID. It is not an enrollment or clone-proof credential.
func InstallationID(guid string) string {
	if len(guid) != 36 || guid[8] != '-' || guid[13] != '-' || guid[18] != '-' || guid[23] != '-' {
		return ""
	}
	canonical := strings.ReplaceAll(guid, "-", "")
	raw, err := hex.DecodeString(canonical)
	if err != nil || len(raw) != 16 || [16]byte(raw) == ([16]byte{}) {
		return ""
	}
	return domain.Hash("lasa.host.windows/v2", string(raw))
}

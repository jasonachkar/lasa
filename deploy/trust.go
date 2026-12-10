// Package deploy embeds LASA's pinned distribution trust anchors.
package deploy

import (
	_ "embed"
	"strings"
)

//go:embed apt/lasa-archive-keyring.asc
var signingKeyringASCII string

//go:embed apt/primary-fingerprint
var primaryFingerprintRaw string

// SigningKeyringASCII returns the pinned ASCII-armored OpenPGP keyring used
// to authenticate LASA release manifests and package repositories.
func SigningKeyringASCII() string {
	return signingKeyringASCII
}

// PrimaryFingerprint returns the pinned 40-hex-character primary OpenPGP
// key fingerprint.
func PrimaryFingerprint() string {
	return strings.TrimSpace(primaryFingerprintRaw)
}

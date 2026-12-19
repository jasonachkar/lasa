//go:build !darwin

package darwin

// LiveHost is unavailable on non-macOS operating systems.
type LiveHost struct{}

// NewLiveHost returns ErrUnsupportedPlatform on non-macOS operating systems.
func NewLiveHost() (*LiveHost, error) {
	return nil, ErrUnsupportedPlatform
}

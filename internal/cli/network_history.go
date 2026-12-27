package cli

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/storage"
)

func persistDiscovery(ctx context.Context, dir, output string, next netsec.Environment) (netsec.Environment, error) {
	const filename = "observations.json"
	if output != "" {
		path, err := filepath.Abs(output)
		base, berr := filepath.Abs(dir)
		if err != nil || berr != nil || strings.EqualFold(filepath.Dir(path), base) {
			return netsec.Environment{}, errors.New("keep exports outside the private history directory")
		}
	}
	d, err := storage.OpenState(dir)
	if err != nil {
		return netsec.Environment{}, errors.New("cannot open private discovery history")
	}
	defer func() { _ = d.Close() }()
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := d.LockExclusiveContext(wait); err != nil {
		return netsec.Environment{}, errors.New("cannot lock discovery history")
	}
	defer func() { _ = d.Unlock() }()
	existing, err := d.ReadPrivateFile(filename, netsec.PassiveHistoryBytes, storage.PrivateFilePolicy{MaxModeBits: 0600, RequireOwnerEUID: true})
	if errors.Is(err, fs.ErrNotExist) {
		existing = nil
	} else if err != nil || len(existing) == 0 {
		return netsec.Environment{}, errors.New("cannot read private discovery history")
	}
	merged, b, err := netsec.UpdatePassiveHistory(existing, next)
	if err != nil {
		return netsec.Environment{}, err
	}
	if ctx.Err() != nil {
		return netsec.Environment{}, ctx.Err()
	}
	if err := d.AtomicFile(filename, b); err != nil {
		return netsec.Environment{}, errors.New("cannot save private discovery history")
	}
	return merged, nil
}

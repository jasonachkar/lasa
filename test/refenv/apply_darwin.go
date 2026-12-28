package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/jasonachkar/lasa/internal/controlspec"
)

func apply() (int, []string) {
	applied := 0
	var failed []string
	for _, it := range controlspec.DarwinV4 {
		if it.SourceKind != controlspec.MacPlist {
			continue
		}
		value := compliant(it)
		kind := "-string"
		if value == "true" || value == "false" {
			kind = "-bool"
		} else if _, err := strconv.Atoi(value); err == nil {
			kind = "-int"
		}
		err := os.MkdirAll(filepath.Dir(it.Path), 0o750)
		if err == nil {
			// #nosec G204 -- catalog constants on a disposable CI machine
			err = exec.Command("/usr/bin/defaults", "write", it.Path, it.Target, kind, value).Run()
		}
		if err != nil {
			failed = append(failed, it.ID+": "+err.Error())
			continue
		}
		applied++
	}
	return applied, failed
}

// restore is only needed on Windows; the Unix runners keep reporting.
func restore() (int, []string) { return 0, nil }

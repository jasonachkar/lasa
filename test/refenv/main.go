// Command refenv writes every declarative setting's hardened value onto a
// disposable CI machine, so conclusive coverage can be measured on a fully
// configured reference environment and each collector is proven to read what it
// claims to. It overwrites security configuration and refuses to run elsewhere.
package main

import (
	"fmt"
	"os"
	"strconv"

	"github.com/jasonachkar/lasa/internal/controlspec"
)

func main() {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("LASA_APPLY_REFERENCE") != "disposable-machine" {
		fmt.Fprintln(os.Stderr, "refenv only runs on a disposable CI machine; see the file comment")
		os.Exit(2)
	}
	action, run := "applied", apply
	if len(os.Args) > 1 && os.Args[1] == "restore" {
		action, run = "restored", restore
	}
	applied, failed := run()
	fmt.Printf("reference settings %s=%d failed=%d\n", action, applied, len(failed))
	for _, f := range failed {
		fmt.Println("  " + f)
	}
}

// compliant returns a value that satisfies the control's expectation.
func compliant(it controlspec.V4Item) string {
	switch it.Eval {
	case controlspec.EvalMin, controlspec.EvalMax:
		return strconv.Itoa(it.Num)
	case controlspec.EvalRange:
		for i := range it.Want {
			if it.Want[i] == '.' {
				return it.Want[:i]
			}
		}
	case controlspec.EvalNotEq:
		if it.Want == "0" {
			return "1"
		}
		return "0"
	}
	return it.Want
}

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/jasonachkar/lasa/internal/cli"
)

func main() {
	applyMemoryLimit()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	root := cli.New(os.Stdout, os.Stderr)
	err := root.ExecuteContext(ctx)
	if err != nil {
		cli.WriteCommandError(root, err)
	}
	os.Exit(cli.ExitCode(err))
}

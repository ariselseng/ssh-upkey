package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ariselseng/ssh-upkey/internal/app"
)

const version = "1.1.0"

func usage(fs *flag.FlagSet) {
	out := fs.Output()
	fmt.Fprintln(out, "ssh-upkey – upgrade your SSH keys to the strongest type each server supports")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Usage:")
	fmt.Fprintln(out, "  ssh-upkey [flags] <host>")
	fmt.Fprintln(out, "  ssh-upkey --all [flags]")
	fmt.Fprintln(out, "  ssh-upkey --rollback [--dry-run] <host>")
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Flags:")
	fmt.Fprintln(out, "  --dry-run    show what would happen without changing anything")
	fmt.Fprintln(out, "  --keep-old   do not remove the old key from the server")
	fmt.Fprintln(out, "  --all        all concrete hosts in ~/.ssh/config (including Include)")
	fmt.Fprintln(out, "  --rollback   restore the latest backup for a host")
	fmt.Fprintln(out, "  --yes        do not ask for confirmation before changing keys")
	fmt.Fprintln(out, "  --version    show version")
}

func main() {
	fs := flag.NewFlagSet("ssh-upkey", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var opts app.Options
	var showVersion bool
	fs.BoolVar(&opts.DryRun, "dry-run", false, "")
	fs.BoolVar(&opts.KeepOld, "keep-old", false, "")
	fs.BoolVar(&opts.All, "all", false, "")
	fs.BoolVar(&opts.Rollback, "rollback", false, "")
	fs.BoolVar(&opts.Yes, "yes", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.Usage = func() { usage(fs) }
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if showVersion {
		fmt.Println("ssh-upkey " + version)
		return
	}
	args := fs.Args()
	if len(args) > 1 {
		fmt.Fprintln(os.Stderr, "ssh-upkey: too many arguments")
		usage(fs)
		os.Exit(2)
	}
	if len(args) == 1 {
		opts.Host = args[0]
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		fmt.Fprintln(os.Stderr, "ssh-upkey: could not determine the home directory")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	a := &app.App{
		Ex:   app.RealExecutor{},
		Home: home,
		In:   os.Stdin,
		Out:  os.Stdout,
		Err:  os.Stderr,
	}
	os.Exit(a.Run(ctx, opts))
}

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/contribute-sh/httpsig/pkg/httpsig"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "--version", "version":
		fmt.Fprintf(stdout, "httpsig %s\n", httpsig.Version())
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "digest", "sign", "verify", "inspect":
		fmt.Fprintf(stderr, "httpsig: subcommand %q is scheduled for upcoming clauses (see spec/clauses/)\n", args[0])
		return 2
	default:
		fmt.Fprintf(stderr, "httpsig: unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: httpsig [--version | --help | <command>]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands (RFC 9421 / RFC 9530 / RFC 9651):")
	fmt.Fprintln(w, "  digest    Compute or verify RFC 9530 Content-Digest / Repr-Digest")
	fmt.Fprintln(w, "  sign      Sign an HTTP message fixture per RFC 9421")
	fmt.Fprintln(w, "  verify    Verify RFC 9421 HTTP message signatures")
	fmt.Fprintln(w, "  inspect   Display the canonical RFC 9421 signature base")
}

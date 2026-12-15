// Command dumpcollect prints the PDB-free report of a Windows dump (a
// user-mode minidump or a kernel crash dump) as JSON.
//
//	dumpcollect [-stack-bytes N] [-frames N] [-compact] dump.dmp
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/jc-lab/go-minidump-parser/analysis/collect"
)

func main() {
	stackBytes := flag.Int("stack-bytes", collect.DefaultStackBytes, "raw stack bytes to keep per thread, from its stack pointer (negative: none)")
	frames := flag.Int("frames", collect.DefaultFrameLimit, "most frames per stack walk")
	compact := flag.Bool("compact", false, "print JSON on one line")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: %s [flags] dump\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	if *stackBytes == 0 {
		*stackBytes = -1
	}
	report, err := collect.CollectFile(flag.Arg(0), collect.Options{StackBytes: *stackBytes, FrameLimit: *frames})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dumpcollect:", err)
		os.Exit(1)
	}
	encoder := json.NewEncoder(os.Stdout)
	if !*compact {
		encoder.SetIndent("", "  ")
	}
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "dumpcollect:", err)
		os.Exit(1)
	}
}

package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bartalor/veintrace/internal/profiler"
)

func main() {
	pid := flag.Uint("pid", 0, "PID of the process to trace")
	flag.Parse()

	if *pid == 0 {
		fmt.Fprintln(os.Stderr, "usage: veintrace --pid <pid>")
		os.Exit(1)
	}

	c := &profiler.SyscallCollector{}
	if err := c.Start(uint32(*pid)); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer c.Stop()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	fmt.Printf("Tracing PID %d... Ctrl+C to stop\n\n", *pid)

	for {
		select {
		case <-ticker.C:
			printSamples(c)
		case <-sig:
			fmt.Println("\nStopping.")
			return
		}
	}
}

func printSamples(c *profiler.SyscallCollector) {
	samples, err := c.Collect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "collect error: %v\n", err)
		return
	}

	fmt.Printf("%-8s %10s %15s %12s\n", "SYSCALL", "COUNT", "TOTAL_NS", "AVG_NS")
	for _, s := range samples {
		avg := uint64(0)
		if s.Count > 0 {
			avg = s.TotalNs / s.Count
		}
		fmt.Printf("%-8d %10d %15d %12d\n", s.SyscallNr, s.Count, s.TotalNs, avg)
	}
	fmt.Println()
}

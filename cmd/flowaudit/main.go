package main

import (
	"flag"
	"fmt"
	"os"
)

const version = "1.0.0"

func main() {
	showVersion := flag.Bool("version", false, "Print FlowAudit version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "FlowAudit v%s — Air-Gapped Offline PCAP/PCAPNG Security Auditor\n\nUsage:\n", version)
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Printf("flowaudit v%s\n", version)
		return
	}
	flag.Usage()
	os.Exit(0)
}

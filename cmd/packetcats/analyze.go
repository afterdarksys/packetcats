package main

import (
	"github.com/afterdarksys/packetcats/internal/analysis"
	"github.com/spf13/cobra"
)

func init() {
	var filter, format string
	var ttl int
	var headers bool
	cmd := &cobra.Command{
		Use:     "analyze CAPTURE",
		Short:   "Report on an offline PCAP or PCAPNG file (use - for stdin)",
		Long:    "Group UDP conversations, find duplicate frames, inspect TTL and measure ICMPv4 echo timing and sequence gaps. Memory use grows with frame count.",
		Example: "  packetcats analyze trace.pcap --filter icmp --initial-ttl 64\n  packetcats analyze trace.pcapng --format timeline",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			report, err := analysis.Analyze(args[0], filter, ttl, headers)
			if err != nil {
				return err
			}
			return report.Write(cmd.OutOrStdout(), format)
		},
	}
	cmd.Flags().StringVar(&filter, "filter", "", "BPF expression")
	cmd.Flags().StringVar(&format, "format", "markdown", "markdown, csv, json, yaml, toml or timeline")
	cmd.Flags().IntVar(&ttl, "initial-ttl", 0, "Assumed sending TTL or hop limit for hop estimates (0 disables)")
	cmd.Flags().BoolVar(&headers, "headers", false, "Include ASCII header diagrams in packet reports")
	rootCmd.AddCommand(cmd)
}

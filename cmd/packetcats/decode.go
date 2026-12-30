package main

import (
	"github.com/afterdarksys/packetcats/pkg/scripting"
	"github.com/spf13/cobra"
)

func init() {
	var script, filter string
	cmd := &cobra.Command{
		Use:   "decode [capture]",
		Short: "Run a Starlark packet_hook(raw) on PCAP or PCAPNG input",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "-"
			if len(args) > 0 {
				path = args[0]
			}
			return scripting.DecodeCapture(script, path, filter)
		},
	}
	cmd.Flags().StringVar(&script, "script", "", "Starlark script defining packet_hook(raw)")
	cmd.Flags().StringVar(&filter, "filter", "", "BPF expression applied before packet_hook")
	cmd.Example = "  packetcats decode trace.pcapng --script inspect.star --filter 'udp port 53'\n  packetcats decode --script inspect.star < trace.pcap"
	cmd.MarkFlagRequired("script")
	rootCmd.AddCommand(cmd)
}

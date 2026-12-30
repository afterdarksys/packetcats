package main

import (
	"fmt"
	"os"

	"github.com/afterdarksys/packetcats/internal/acl"
	"github.com/spf13/cobra"
)

func init() {
	var live bool
	var path, iface, receive string
	cmd := &cobra.Command{
		Use: "acl PLAN.json", Short: "Validate a firewall test plan, export a PCAP or run lab checks",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			p, err := acl.Read(f)
			if err != nil {
				return err
			}
			if receive != "" {
				return p.Receive(cmd.OutOrStdout(), iface, receive)
			}
			if live {
				return p.Run(cmd.Context(), cmd.OutOrStdout(), iface)
			}
			if path == "-" {
				return p.WritePCAP(cmd.OutOrStdout())
			}
			if path != "" {
				out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
				if err != nil {
					return err
				}
				if err := p.WritePCAP(out); err != nil {
					out.Close()
					return err
				}
				return out.Close()
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Validated %d cases. No traffic sent.\n", len(p.Cases))
			return nil
		},
	}
	cmd.Flags().BoolVar(&live, "run", false, "Perform the lab checks and print JSON lines")
	cmd.Flags().StringVar(&iface, "interface", "", "Interface for multicast and IGMP")
	cmd.Flags().StringVar(&path, "pcap", "", "Write synthetic raw IP PCAP to a new file or - for stdout")
	cmd.Flags().StringVar(&receive, "receive", "", "Listen for one named data case for up to 60 seconds")
	cmd.MarkFlagsMutuallyExclusive("run", "pcap", "receive")
	rootCmd.AddCommand(cmd)
}

package capture

import (
	"fmt"
	"io"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// Read visits each matching frame in file order. Use "-" for stdin.
func Read(path, filter string, visit func([]byte, gopacket.CaptureInfo, layers.LinkType)) error {
	handle, err := pcap.OpenOffline(path)
	if err != nil {
		return fmt.Errorf("open capture %q: %w", path, err)
	}
	defer handle.Close()
	if filter != "" {
		if err := handle.SetBPFFilter(filter); err != nil {
			return fmt.Errorf("BPF filter: %w", err)
		}
	}
	for {
		data, info, err := handle.ReadPacketData()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read capture: %w (%v)", err, handle.Error())
		}
		visit(data, info, handle.LinkType())
	}
}

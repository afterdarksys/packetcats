package scripting

import (
	"os"
	"testing"
	"time"

	"github.com/afterdarksys/packetcats/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"go.starlark.net/starlark"
)

func TestPacketBuiltins(t *testing.T) {
	globals, err := starlark.ExecFile(&starlark.Thread{}, "test.star", `
ip = packet.new_ipv4("192.0.2.1", "192.0.2.2")
tcp = packet.assemble([ip, packet.new_tcp(1234, 80, {"ack": True, "fin": True}, seq=4294967295, ack=17)])
udp = packet.assemble([ip, packet.new_udp(1234, 5678), packet.new_payload("hello")])
ping = packet.assemble([ip, packet.new_icmp_echo(42, 7)])
changes = packet.diff(b"ab", b"acd")
same = packet.diff(tcp, tcp)
entropy = packet.entropy(b"abab")
empty = packet.entropy(b"")
mutated = fuzz.mutate(b"x", intensity=1.0)
`, starlark.StringDict{"packet": PacketModule(), "fuzz": FuzzModule()})
	if err != nil {
		t.Fatal(err)
	}
	decode := func(name string, typ gopacket.LayerType) gopacket.Layer {
		t.Helper()
		p := gopacket.NewPacket([]byte(globals[name].(starlark.Bytes)), layers.LayerTypeIPv4, gopacket.Default)
		if p.Layer(typ) == nil {
			t.Fatal(p)
		}
		return p.Layer(typ)
	}
	tcp := decode("tcp", layers.LayerTypeTCP).(*layers.TCP)
	if !tcp.FIN || !tcp.ACK || tcp.Seq != 4294967295 || tcp.Ack != 17 {
		t.Error(tcp)
	}
	udp := decode("udp", layers.LayerTypeUDP).(*layers.UDP)
	if udp.SrcPort != 1234 || udp.DstPort != 5678 || string(udp.Payload) != "hello" {
		t.Error(udp)
	}
	ping := decode("ping", layers.LayerTypeICMPv4).(*layers.ICMPv4)
	if ping.TypeCode.Type() != 8 || ping.TypeCode.Code() != 0 || ping.Id != 42 || ping.Seq != 7 {
		t.Error(ping)
	}
	if globals["changes"] != starlark.String("00000001  62 -> 63\n00000002  -- -> 64") || globals["same"] != starlark.String("") {
		t.Error(globals["changes"], globals["same"])
	}
	if globals["entropy"] != starlark.Float(1) || globals["empty"] != starlark.Float(0) {
		t.Error(globals["entropy"], globals["empty"])
	}
	if globals["mutated"] == starlark.Bytes("x") {
		t.Error("expected mutation")
	}
}

func TestCaptureFilter(t *testing.T) {
	for _, format := range []string{"pcap", "pcapng"} {
		t.Run(format, func(t *testing.T) {
			f, err := os.CreateTemp(t.TempDir(), "*."+format)
			if err != nil {
				t.Fatal(err)
			}
			var w interface {
				WritePacket(gopacket.CaptureInfo, []byte) error
			}
			if format == "pcap" {
				writer := pcapgo.NewWriter(f)
				if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
					t.Fatal(err)
				}
				w = writer
			} else {
				iface := pcapgo.DefaultNgInterface
				iface.LinkType = layers.LinkTypeEthernet
				iface.SnapLength = 65535
				writer, err := pcapgo.NewNgWriterInterface(f, iface, pcapgo.DefaultNgWriterOptions)
				if err != nil {
					t.Fatal(err)
				}
				w = writer
			}
			for _, typ := range []byte{0x00, 0x06} {
				frame := make([]byte, 60)
				frame[12], frame[13] = 8, typ
				if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), Length: 60, CaptureLength: 60}, frame); err != nil {
					t.Fatal(err)
				}
			}
			if ng, ok := w.(*pcapgo.NgWriter); ok {
				if err := ng.Flush(); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			count := 0
			err = capture.Read(f.Name(), "arp", func(data []byte, _ gopacket.CaptureInfo, _ layers.LinkType) {
				count++
				if data[13] != 6 {
					t.Error("unexpected frame")
				}
			})
			if err != nil || count != 1 {
				t.Fatalf("count %d, error %v", count, err)
			}
			if err := capture.Read(f.Name(), "udp and (", func([]byte, gopacket.CaptureInfo, layers.LinkType) {}); err == nil {
				t.Error("accepted invalid BPF")
			}
		})
	}
}

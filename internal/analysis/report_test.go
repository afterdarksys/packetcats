package analysis

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"
)

func TestAnalyze(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "*.pcap")
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeRaw); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	write := func(reverse bool, transport gopacket.SerializableLayer) {
		t.Helper()
		ip := &layers.IPv4{Version: 4, TTL: 1, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2), Protocol: layers.IPProtocolICMPv4}
		if reverse {
			ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		}
		if u, ok := transport.(*layers.UDP); ok {
			ip.Protocol = layers.IPProtocolUDP
			if err := u.SetNetworkLayerForChecksum(ip); err != nil {
				t.Fatal(err)
			}
		}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, transport, gopacket.Payload("private")); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: now, CaptureLength: len(data), Length: len(data)}, data); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Millisecond)
	}
	for _, seq := range []uint16{65534, 2, 0, 0} {
		write(false, &layers.ICMPv4{Id: 42, Seq: seq, TypeCode: layers.CreateICMPv4TypeCode(8, 0)})
	}
	write(true, &layers.ICMPv4{Id: 42, Seq: 2})
	write(false, &layers.UDP{SrcPort: 1234, DstPort: 5678})
	write(true, &layers.UDP{SrcPort: 5678, DstPort: 1234})
	write(false, &layers.UDP{SrcPort: 1234, DstPort: 5679})
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := Analyze(f.Name(), "", 64, true)
	if err != nil {
		t.Fatal(err)
	}
	rows := report.Packets
	if len(rows) != 8 {
		t.Fatalf("got %d packets", len(rows))
	}
	if rows[0]["hops"] != "63" || rows[0]["ttl_warning"] == "" || !strings.Contains(rows[0]["headers"], "IPv4") || strings.Contains(rows[0]["headers"], "70 72 69 76") {
		t.Fatal(rows[0])
	}
	if rows[1]["missing_before"] != "65535,1" || rows[2]["order"] != "late" || rows[3]["order"] != "repeat" || rows[3]["duplicate_of"] != "3" || rows[4]["rtt"] != "3ms" {
		t.Fatal(rows[:5])
	}
	if rows[5]["udp_stream"] != "1" || rows[6]["udp_stream"] != "1" || rows[7]["udp_stream"] != "2" {
		t.Fatal(rows[5:])
	}
	for _, format := range []string{"json", "yaml", "toml", "markdown", "csv", "timeline"} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			if err := report.Write(&out, format); err != nil {
				t.Fatal(err)
			}
			var got Report
			var err error
			switch format {
			case "json":
				err = json.Unmarshal(out.Bytes(), &got)
			case "yaml":
				err = yaml.Unmarshal(out.Bytes(), &got)
			case "toml":
				err = toml.Unmarshal(out.Bytes(), &got)
			case "csv":
				records, err := csv.NewReader(&out).ReadAll()
				if err != nil || len(records) != 9 {
					t.Fatal(err, len(records))
				}
				return
			case "markdown":
				if !strings.Contains(out.String(), "missing_before") || strings.Count(out.String(), "\n") != 10 {
					t.Fatal(out.String())
				}
				return
			case "timeline":
				if strings.Count(out.String(), "#") != 8 {
					t.Fatal(out.String())
				}
				return
			}
			if err != nil || !reflect.DeepEqual(report, got) {
				t.Fatal(err, out.String())
			}
		})
	}
}

func TestLatePacketsCloseGap(t *testing.T) {
	s := sequence{seen: map[int]bool{}}
	gapRow := Row{}
	s.add(Row{}, 1)
	s.add(gapRow, 4)
	s.add(Row{}, 3)
	s.add(Row{}, 2)
	s.finish()
	if gapRow["missing_before"] != "" {
		t.Fatal(gapRow)
	}
}

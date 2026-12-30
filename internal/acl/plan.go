// Package acl runs small, explicit lab checks and builds corresponding PCAP fixtures.
package acl

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/afterdarksys/packetcats/pkg/generator"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type Plan struct {
	Target netip.Addr
	Group  netip.Addr
	Cases  []Case
}
type Case struct {
	Name     string
	Protocol string
	Port     uint16
	Expect   string
}

func Read(r io.Reader) (Plan, error) {
	var p Plan
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	if d.Decode(new(any)) != io.EOF {
		return p, fmt.Errorf("expected one JSON plan")
	}
	if p.Target.Zone() != "" || !(p.Target.IsPrivate() || p.Target.IsLoopback()) || p.Target.Is4In6() {
		return p, fmt.Errorf("target must be a private or loopback IP")
	}
	if len(p.Cases) < 1 || len(p.Cases) > 16 {
		return p, fmt.Errorf("expected 1 to 16 cases")
	}
	names := map[string]bool{}
	for _, c := range p.Cases {
		if c.Name == "" || names[c.Name] || (c.Expect != "allow" && c.Expect != "deny") {
			return p, fmt.Errorf("each case needs a unique name and allow or deny expectation: %q", c.Name)
		}
		names[c.Name] = true
		switch c.Protocol {
		case "tcp", "udp":
		case "icmp":
			if !p.Target.Is4() {
				return p, fmt.Errorf("icmp requires IPv4")
			}
		case "igmp", "multicast":
			if !p.Target.Is4() || !p.Group.Is4() || p.Group.As4()[0] != 239 {
				return p, fmt.Errorf("multicast and igmp require IPv4 and a 239/8 group")
			}
		default:
			return p, fmt.Errorf("unknown protocol %q", c.Protocol)
		}
		if (c.Port == 0) != (c.Protocol == "icmp" || c.Protocol == "igmp") {
			return p, fmt.Errorf("%s: specify a nonzero port only for TCP or UDP data", c.Name)
		}
	}
	return p, nil
}

const marker = "packetcats-acl\n"

func (p Plan) WritePCAP(w io.Writer) error {
	out := pcapgo.NewWriter(w)
	if err := out.WriteFileHeader(65535, layers.LinkTypeRaw); err != nil {
		return err
	}
	for i, c := range p.Cases {
		b, err := p.packet(c)
		if err != nil {
			return err
		}
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(int64(i+1), 0), CaptureLength: len(b), Length: len(b)}
		if err := out.WritePacket(ci, b); err != nil {
			return err
		}
	}
	return nil
}

func (p Plan) packet(c Case) ([]byte, error) {
	src := net.ParseIP("192.0.2.1").To4()
	if p.Target.Is6() {
		src = net.ParseIP("2001:db8::1")
	}
	dst := net.IP(p.Target.AsSlice())
	data := gopacket.Payload(marker)
	switch c.Protocol {
	case "tcp", "udp":
		return generator.TransportPacket(src, dst, c.Protocol, 49152, c.Port, data)
	case "multicast":
		return generator.TransportPacket(src, p.Group.AsSlice(), "udp", 49152, c.Port, data)
	}
	ip := &layers.IPv4{Version: 4, SrcIP: src, DstIP: dst, TTL: 64, Protocol: layers.IPProtocolICMPv4}
	var control gopacket.SerializableLayer = &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 1, Seq: 1}
	if c.Protocol == "igmp" {
		ip.Protocol = layers.IPProtocolIGMP
		ip.DstIP = p.Group.AsSlice()
		ip.TTL = 1
		ip.Options = []layers.IPv4Option{{OptionType: 148, OptionLength: 4, OptionData: []byte{0, 0}}}
		// IGMPv2 membership report with one's-complement checksum.
		report := append([]byte{0x16, 0, 0, 0}, ip.DstIP...)
		sum := uint32(0x1600) + uint32(binary.BigEndian.Uint16(report[4:])) + uint32(binary.BigEndian.Uint16(report[6:]))
		for sum > 65535 {
			sum = sum>>16 + sum&65535
		}
		binary.BigEndian.PutUint16(report[2:], ^uint16(sum))
		control = gopacket.Payload(report)
		data = nil
	}
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, control, data)
	return buf.Bytes(), err
}

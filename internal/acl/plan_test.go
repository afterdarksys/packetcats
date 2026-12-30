package acl

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestFixtures(t *testing.T) {
	f, err := os.Open("../../examples/firewall.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := Read(f)
	if err != nil {
		t.Fatal(err)
	}
	check := func(types ...gopacket.LayerType) {
		var buf bytes.Buffer
		if err := p.WritePCAP(&buf); err != nil {
			t.Fatal(err)
		}
		r, err := pcapgo.NewReader(&buf)
		if err != nil {
			t.Fatal(err)
		}
		for _, typ := range types {
			data, _, err := r.ReadPacketData()
			if err != nil {
				t.Fatal(err)
			}
			pkt := gopacket.NewPacket(data, r.LinkType(), gopacket.Default)
			if pkt.Layer(typ) == nil {
				t.Fatalf("missing %s: %s", typ, pkt)
			}
			if typ == layers.LayerTypeIGMP {
				ip := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
				if ip.TTL != 1 || !ip.DstIP.Equal(p.Group.AsSlice()) || ip.Payload[0] != 0x16 {
					t.Fatal(pkt)
				}
			}
		}
		if _, _, err := r.ReadPacketData(); err != io.EOF {
			t.Fatal("expected EOF")
		}
	}
	check(layers.LayerTypeTCP, layers.LayerTypeUDP, layers.LayerTypeICMPv4, layers.LayerTypeIGMP, layers.LayerTypeUDP)
	p.Target = netip.MustParseAddr("fd00::1")
	p.Cases = p.Cases[:2]
	check(layers.LayerTypeTCP, layers.LayerTypeUDP)
}

func TestRejectPlan(t *testing.T) {
	valid := `{"target":"127.0.0.1","cases":[{"name":"one","protocol":"udp","port":1234,"expect":"deny"}]}`
	for _, bad := range []string{valid + "{}", strings.ReplaceAll(valid, "1234", "0"), strings.ReplaceAll(valid, "udp", "multicast"), strings.ReplaceAll(valid, "deny", "maybe"), strings.ReplaceAll(valid, "127.0.0.1", "192.0.2.1")} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestEcho(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			p := Plan{Target: netip.MustParseAddr("127.0.0.1")}
			c := Case{Name: "echo", Protocol: network, Expect: "allow"}
			if network == "tcp" {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				c.Port = uint16(ln.Addr().(*net.TCPAddr).Port)
				go func() {
					conn, e := ln.Accept()
					if e == nil {
						defer conn.Close()
						io.Copy(conn, conn)
					}
				}()
			} else {
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				c.Port = uint16(conn.LocalAddr().(*net.UDPAddr).Port)
				c.Expect = "deny"
				go func() {
					b := make([]byte, 100)
					n, a, e := conn.ReadFromUDP(b)
					if e == nil {
						conn.WriteToUDP(b[:n], a)
					}
				}()
			}
			p.Cases = []Case{c}
			var out bytes.Buffer
			err := p.Run(context.Background(), &out, "")
			var r result
			if e := json.Unmarshal(out.Bytes(), &r); e != nil {
				t.Fatal(e)
			}
			if c.Expect == "allow" && (err != nil || r.Verdict != "pass") || c.Expect == "deny" && (err == nil || r.Verdict != "fail") {
				t.Fatal(r, err)
			}
		})
	}
}

package analysis

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type Row map[string]string
type Report struct {
	Packets []Row `json:"packets" yaml:"packets" toml:"packets"`
}

type echoFlow struct {
	src, dst netip.Addr
	id       uint16
	reply    bool
}
type echoKey struct {
	flow echoFlow
	seq  uint16
}

type Analyzer struct {
	report     Report
	seen       map[[32]byte]int
	streams    map[[2]netip.AddrPort]int
	pending    map[echoKey]time.Time
	series     map[echoFlow]*sequence
	initialTTL int
	headers    bool
}

// New creates an offline analyzer. Zero disables hop estimates.
func New(initialTTL int, headers bool) (*Analyzer, error) {
	if initialTTL < 0 || initialTTL > 255 {
		return nil, fmt.Errorf("initial TTL must be 0 through 255")
	}
	return &Analyzer{
		report:     Report{Packets: []Row{}},
		seen:       make(map[[32]byte]int),
		streams:    make(map[[2]netip.AddrPort]int),
		pending:    make(map[echoKey]time.Time),
		series:     make(map[echoFlow]*sequence),
		initialTTL: initialTTL,
		headers:    headers,
	}, nil
}

// Finish resolves sequence gaps after processing all frames.
func (a *Analyzer) Finish() Report {
	for _, s := range a.series {
		s.finish()
	}
	return a.report
}

// Add consumes one frame in capture order. The caller can reuse raw after return.
func (a *Analyzer) Add(raw []byte, info gopacket.CaptureInfo, link layers.LinkType) {
	n := len(a.report.Packets) + 1
	r := Row{"frame": strconv.Itoa(n), "time": info.Timestamp.UTC().Format(time.RFC3339Nano), "bytes": strconv.Itoa(len(raw)), "protocol": "unknown"}
	r["link"] = link.String()
	a.report.Packets = append(a.report.Packets, r)
	if info.Length > len(raw) {
		r["truncated"] = "yes"
	} else {
		sum := sha256.Sum256(raw)
		if first, ok := a.seen[sum]; ok {
			r["duplicate_of"] = strconv.Itoa(first)
		} else {
			a.seen[sum] = n
		}
	}
	p := gopacket.NewPacket(raw, link, gopacket.NoCopy)
	if p.ErrorLayer() != nil {
		r["decode_error"] = "yes"
	}
	if tag, ok := p.Layer(layers.LayerTypeDot1Q).(*layers.Dot1Q); ok {
		r["vlan"] = strconv.Itoa(int(tag.VLANIdentifier))
	}
	if a.headers {
		r["headers"] = diagram(p)
	}
	var src, dst netip.Addr
	var ttl int
	switch ip := p.NetworkLayer().(type) {
	case *layers.IPv4:
		if len(ip.SrcIP) != 4 || len(ip.DstIP) != 4 {
			r["decode_error"] = "yes"
			return
		}
		src = netip.AddrFrom4([4]byte(ip.SrcIP))
		dst = netip.AddrFrom4([4]byte(ip.DstIP))
		ttl = int(ip.TTL)
		r["protocol"] = ip.Protocol.String()
	case *layers.IPv6:
		if len(ip.SrcIP) != 16 || len(ip.DstIP) != 16 {
			r["decode_error"] = "yes"
			return
		}
		src = netip.AddrFrom16([16]byte(ip.SrcIP))
		dst = netip.AddrFrom16([16]byte(ip.DstIP))
		ttl = int(ip.HopLimit)
		r["protocol"] = ip.NextHeader.String()
	default:
		if p.LinkLayer() != nil {
			r["protocol"] = p.LinkLayer().LayerType().String()
		}
		return
	}
	r["src"], r["dst"] = src.String(), dst.String()
	r["ttl"] = strconv.Itoa(ttl)
	if ttl <= 1 {
		r["ttl_warning"] = "near expiry"
	}
	if a.initialTTL > 0 {
		if ttl > a.initialTTL {
			r["ttl_warning"] = "above initial TTL"
		} else {
			r["hops"] = strconv.Itoa(a.initialTTL - ttl)
		}
	}
	if tcp, ok := p.TransportLayer().(*layers.TCP); ok {
		r["src"] = netip.AddrPortFrom(src, uint16(tcp.SrcPort)).String()
		r["dst"] = netip.AddrPortFrom(dst, uint16(tcp.DstPort)).String()
		r["protocol"] = "TCP"
	}
	if udp, ok := p.TransportLayer().(*layers.UDP); ok {
		key := [2]netip.AddrPort{netip.AddrPortFrom(src, uint16(udp.SrcPort)), netip.AddrPortFrom(dst, uint16(udp.DstPort))}
		r["src"], r["dst"] = key[0].String(), key[1].String()
		if key[0].Compare(key[1]) > 0 {
			key[0], key[1] = key[1], key[0]
		}
		if a.streams[key] == 0 {
			a.streams[key] = len(a.streams) + 1
		}
		r["udp_stream"] = strconv.Itoa(a.streams[key])
		r["protocol"] = "UDP"
	}
	if icmp, ok := p.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4); ok {
		typ := icmp.TypeCode.Type()
		if typ == layers.ICMPv4TypeEchoRequest || typ == layers.ICMPv4TypeEchoReply {
			a.echo(r, echoFlow{src, dst, icmp.Id, typ == layers.ICMPv4TypeEchoReply}, icmp.Seq, info.Timestamp)
		}
	}
}

func (a *Analyzer) echo(r Row, flow echoFlow, seq uint16, at time.Time) {
	r["echo_id"], r["seq"] = strconv.Itoa(int(flow.id)), strconv.Itoa(int(seq))
	r["echo"] = "request"
	s := a.series[flow]
	if s == nil {
		s = &sequence{seen: make(map[int]bool)}
		a.series[flow] = s
	}
	s.add(r, seq)
	if !flow.reply {
		k := echoKey{flow, seq}
		if _, exists := a.pending[k]; !exists || r["order"] != "repeat" {
			a.pending[k] = at
		}
		return
	}
	r["echo"] = "reply"
	k := echoKey{echoFlow{flow.dst, flow.src, flow.id, false}, seq}
	if start, ok := a.pending[k]; ok && !at.Before(start) {
		r["rtt"] = at.Sub(start).String()
		delete(a.pending, k)
	}
}

// Unwrap 16-bit sequence numbers relative to the highest observed value.
// Jumps of half the sequence space or more are interpreted as late arrivals.
type sequence struct {
	high int
	seen map[int]bool
	gaps []gap
}
type gap struct {
	start, end int
	row        Row
}

func (s *sequence) add(r Row, seq uint16) {
	value := int(seq)
	if len(s.seen) > 0 {
		value = s.high + int(int16(seq-uint16(s.high)))
		switch {
		case s.seen[value]:
			r["order"] = "repeat"
			return
		case value < s.high:
			r["order"] = "late"
		case value > s.high+1:
			s.gaps = append(s.gaps, gap{s.high + 1, value, r})
		}
	}
	if len(s.seen) == 0 || value > s.high {
		s.high = value
	}
	s.seen[value] = true
}

func (s *sequence) finish() {
	if len(s.gaps) == 0 {
		return
	}
	values := slices.Sorted(maps.Keys(s.seen))
	for _, g := range s.gaps {
		var missing []string
		start := g.start
		i, _ := slices.BinarySearch(values, start)
		for ; start < g.end; i++ {
			end := values[i]
			for start < end {
				last := min(end-1, start|65535)
				part := strconv.Itoa(int(uint16(start)))
				if last > start {
					part += "-" + strconv.Itoa(int(uint16(last)))
				}
				missing = append(missing, part)
				start = last + 1
			}
			start = end + 1
		}
		if len(missing) > 0 {
			g.row["missing_before"] = strings.Join(missing, ",")
		}
	}
}

func diagram(p gopacket.Packet) string {
	var b strings.Builder
	offset := 0
	for _, layer := range p.Layers() {
		data := layer.LayerContents()
		if len(data) == 0 || layer.LayerType() == gopacket.LayerTypePayload || (p.ApplicationLayer() != nil && layer.LayerType() == p.ApplicationLayer().LayerType()) || layer.LayerType() == gopacket.LayerTypeDecodeFailure {
			break
		}
		fmt.Fprintf(&b, "+--- %s (%d bytes) ---+\n", layer.LayerType(), len(data))
		for len(data) > 0 {
			size := min(8, len(data))
			fmt.Fprintf(&b, "| %04x | % -23x |\n", offset, data[:size])
			offset += size
			data = data[size:]
		}
		if (p.TransportLayer() != nil && layer.LayerType() == p.TransportLayer().LayerType()) || layer.LayerType() == layers.LayerTypeICMPv4 {
			break
		}
	}
	return b.String()
}

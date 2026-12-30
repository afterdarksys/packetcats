package acl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"time"

	"golang.org/x/net/ipv4"
)

type result struct {
	Case
	Destination netip.Addr
	Observation string
	Verdict     string
	ElapsedMS   int64
}

func (p Plan) Run(ctx context.Context, w io.Writer, iface string) error {
	var nic *net.Interface
	for _, c := range p.Cases {
		if c.Protocol == "multicast" || c.Protocol == "igmp" {
			var err error
			nic, err = net.InterfaceByName(iface)
			if err != nil {
				return fmt.Errorf("provide --interface for multicast or IGMP: %w", err)
			}
			break
		}
	}
	enc := json.NewEncoder(w)
	unresolved := 0
	for i, c := range p.Cases {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		r := result{Case: c, Destination: p.Target, Verdict: "inconclusive"}
		if c.Protocol == "multicast" || c.Protocol == "igmp" {
			r.Destination = p.Group
		}
		start := time.Now()
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := r.probe(probe, nic)
		cancel()
		r.ElapsedMS = time.Since(start).Milliseconds()
		switch {
		case err != nil:
			r.Observation = err.Error()
		case c.Protocol == "igmp":
			r.Observation = "local membership joined and released"
		case c.Protocol == "multicast":
			r.Observation = "datagram submitted locally"
		default:
			r.Observation = "reply verified"
			r.Verdict = "pass"
			if c.Expect == "deny" {
				r.Verdict = "fail"
			}
		}
		if r.Verdict != "pass" {
			unresolved++
		}
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	if unresolved > 0 {
		return fmt.Errorf("%d failed or inconclusive cases", unresolved)
	}
	return nil
}

func (r result) probe(ctx context.Context, nic *net.Interface) error {
	switch r.Protocol {
	case "icmp":
		cmd := exec.CommandContext(ctx, "ping", "-n", "-c", "1", r.Destination.String())
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("ping: %w", err)
		}
		return nil
	case "igmp":
		listener, err := net.ListenMulticastUDP("udp4", nic, &net.UDPAddr{IP: r.Destination.AsSlice()})
		if err != nil {
			return err
		}
		defer listener.Close()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
			return nil
		}
	case "multicast":
		conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			return err
		}
		defer conn.Close()
		pkt := ipv4.NewPacketConn(conn)
		if err := pkt.SetMulticastInterface(nic); err != nil {
			return err
		}
		if err := pkt.SetMulticastTTL(2); err != nil {
			return err
		}
		_, err = conn.WriteTo([]byte(marker), &net.UDPAddr{IP: r.Destination.AsSlice(), Port: int(r.Port)})
		return err
	}
	addr := netip.AddrPortFrom(r.Destination, r.Port)
	conn, err := new(net.Dialer).DialContext(ctx, r.Protocol, addr.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, marker); err != nil {
		return err
	}
	b := make([]byte, len(marker)+1)
	var n int
	if r.Protocol == "tcp" {
		n, err = io.ReadFull(conn, b[:len(marker)])
	} else {
		n, err = conn.Read(b)
	}
	if err != nil {
		return err
	}
	if string(b[:n]) != marker {
		return fmt.Errorf("unexpected echo response")
	}
	return nil
}

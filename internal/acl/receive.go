package acl

import (
	"fmt"
	"io"
	"net"
	"time"
)

// Receive observes one marker on the destination host. A timeout is ambiguous.
func (p Plan) Receive(w io.Writer, iface, name string) error {
	for _, c := range p.Cases {
		if c.Name != name {
			continue
		}
		deadline := time.Now().Add(time.Minute)
		if c.Protocol == "tcp" {
			ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: p.Target.AsSlice(), Port: int(c.Port)})
			if err != nil {
				return err
			}
			defer ln.Close()
			if err := ln.SetDeadline(deadline); err != nil {
				return err
			}
			conn, err := ln.AcceptTCP()
			if err != nil {
				return err
			}
			defer conn.Close()
			if err := conn.SetDeadline(deadline); err != nil {
				return err
			}
			b := make([]byte, len(marker))
			if _, err := io.ReadFull(conn, b); err != nil {
				return err
			}
			if string(b) != marker {
				return fmt.Errorf("unexpected TCP data")
			}
			fmt.Fprintf(w, "%q received from %s\n", name, conn.RemoteAddr())
			_, err = conn.Write(b)
			return err
		}
		var conn *net.UDPConn
		var err error
		switch c.Protocol {
		case "udp":
			conn, err = net.ListenUDP("udp", &net.UDPAddr{IP: p.Target.AsSlice(), Port: int(c.Port)})
		case "multicast":
			nic, e := net.InterfaceByName(iface)
			if e != nil {
				return fmt.Errorf("provide --interface for multicast: %w", e)
			}
			conn, err = net.ListenMulticastUDP("udp4", nic, &net.UDPAddr{IP: p.Group.AsSlice(), Port: int(c.Port)})
		default:
			return fmt.Errorf("receive supports tcp, udp and multicast")
		}
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
		b := make([]byte, len(marker)+1)
		n, peer, err := conn.ReadFromUDP(b)
		if err != nil {
			return err
		}
		if string(b[:n]) != marker {
			return fmt.Errorf("unexpected UDP data")
		}
		fmt.Fprintf(w, "%q received from %s\n", name, peer)
		if c.Protocol == "udp" {
			_, err = conn.WriteToUDP(b[:n], peer)
		}
		return err
	}
	return fmt.Errorf("unknown case %q", name)
}

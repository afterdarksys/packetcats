# PacketCats Feature Expansion Ideas

20 of 55 features are marked **COMPLETE**. The notes give the verified scope and entry point for each.

## **Packet Generation (17 features)**

1. **COMPLETE** **TCP Packet Generator** — Use `packet.new_tcp(src_port, dst_port, flags={"ack": True}, seq=10, ack=20)` with `packet.assemble`. The ACK flag and acknowledgment number are independent.
2. **TCP 3-Way Handshake Simulator** - Generate complete handshake sequences
3. **COMPLETE** **UDP Packet Generator** — Combine `packet.new_udp(src_port, dst_port)` and `packet.new_payload("hello")` in `packet.assemble`.
4. **IPv6 Packet Generator** - Full IPv6 support with extension headers
5. **COMPLETE** **ICMP Echo/Ping Generator** — Use `packet.new_icmp_echo(id=42, seq=7)` for an IPv4 echo request.
6. **ICMP Traceroute Generator** - TTL-expiring packets for route tracing
7. **ARP Request/Response Generator** - ARP spoofing/testing packets
8. **IGMP Join/Leave Generator** - Multicast group management
9. **BGP Message Generator** - OPEN/UPDATE/KEEPALIVE/NOTIFICATION messages
10. **OSPF Packet Generator** - Hello, LSA, DBD packets
11. **RIP v1/v2 Generator** - Routing update packets
12. **DHCP Full Cycle** - Discover/Offer/Request/Ack/Release/NAK
13. **COMPLETE** **HTTP Request Generator** — Generate HTTP/1.1 bytes offline with `http.request("PUT", "https://example.test/path", data="hello", headers={"X-Test": "yes"})`. GET and POST also work.
14. **COMPLETE** **DNS Query Generator** — Generate DNS wire bytes offline with `dns.question("example.test", type="AAAA")`. Supports A, AAAA, MX, TXT and ANY.
15. **Fragmented Packet Generator** - IP fragmentation testing
16. **Malformed Packet Generator** - Invalid checksums, bad headers for testing
17. **Packet Replay from Template** - Load and send from saved templates

## **Packet Capture (8 features)**

18. **Live Interface Capture** - Capture from network interface (requires root)
19. **COMPLETE** **Pcap File Reader** — Use `packetcats decode trace.pcapng --script inspect.star` or pipe a capture to stdin. The script defines `packet_hook(raw)`. Format support follows libpcap. Local tests passed with a PCAPNG snapshot length of 65535 and failed with an unspecified length.
20. **COMPLETE** **Pcap File Writer** — Use `packetcats acl examples/firewall.json --pcap trace.pcap` for generated raw IP packets from an ACL plan. Live capture export remains open.
21. **COMPLETE** **BPF Filter Support** — Add `--filter "udp port 53"` to `decode` to filter offline input before the script runs.
22. **Ring Buffer Capture** - Memory-efficient continuous capture
23. **Multi-Interface Capture** - Capture from multiple interfaces simultaneously
24. **Promiscuous Mode Toggle** - Enable/disable promiscuous mode
25. **Snapshot Length Control** - Configure capture buffer size

## **Analysis & Debugging (17 features)**

26. **COMPLETE** **Packet Diff Tool** — Use `print(packet.diff(left, right))` to show only differing hex offsets and byte values. A missing byte appears as `--`.
27. **Protocol Validator** - Verify packet conforms to RFC specs
28. **Checksum Verification** - Validate IP/TCP/UDP checksums
29. **COMPLETE** **TTL Analysis** — Use `analyze --initial-ttl 64` to estimate hops from an assumed starting value. Reports include IPv4 TTL or IPv6 hop limit and flag values at or below one.
30. **COMPLETE** **Latency Measurement** — The `rtt` column matches ICMPv4 echo replies to requests by reversed addresses, ID and sequence using capture timestamps.
31. **Packet Reassembly** - Reconstruct fragmented IP packets
32. **TCP Flow Tracking** - Follow complete TCP sessions
33. **COMPLETE** **UDP Stream Reconstruction** — The `udp_stream` column groups both directions of a UDP endpoint pair in capture order.
34. **Bandwidth Calculator** - Real-time throughput statistics
35. **COMPLETE** **Packet Loss Detection** — The `missing_before` column lists ICMPv4 echo sequence gaps still open after late arrivals. Missing observations suggest possible loss and can also result from filtering.
36. **COMPLETE** **Duplicate Detector** — The `duplicate_of` column references the first byte-identical frame in the filtered capture. Truncated frames are excluded.
37. **COMPLETE** **Out-of-Order Detection** — The `order` column distinguishes late and repeated ICMPv4 echo sequences by direction, address pair and ID. Handles 16-bit wraparound assuming jumps below 32768.
38. **Protocol Anomaly Detection** - Detect unusual protocol behavior
39. **COMPLETE** **Payload Entropy Analysis** — Use `packet.entropy(payload)` for Shannon entropy in bits per byte (0–8). Pass payload bytes without headers. High entropy alone cannot identify encryption or compression.
40. **Geolocation Lookup** - IP to geographic location
41. **Port Scanner Detection** - Identify scanning patterns
42. **COMPLETE** **Header Visualization** — Add `--headers` to include ASCII diagrams of decoded header bytes with layer names and hexadecimal offsets.

## **DPI & Identification (5 features)**

43. **Service Fingerprinting** - Identify services (HTTP, SSH, FTP, SMTP, etc.)
44. **TLS Certificate Extraction** - Parse and display SSL/TLS certs
45. **Tor Traffic Detection** - Identify Tor protocol patterns
46. **VPN/Tunnel Detection** - Detect IPSEC/OpenVPN/WireGuard
47. **Application Protocol ID** - Layer 7 protocol classification

## **Output & Reporting (3 features)**

48. **Statistics Dashboard** - Real-time packet/protocol/bandwidth stats
49. **COMPLETE** **Export to Formats** — Use `analyze --format` with `json`, `yaml`, `toml`, `csv` or `markdown` (default).
50. **COMPLETE** **Timeline Visualization** — Use `analyze --format timeline` for an ASCII histogram of packet counts over equal time intervals.

## **Advanced Features (Bonus)**

51. **Rogue DHCP Server Simulator** - For testing network security
52. **BGP Route Injection POC** - Security research tool
53. **DNS Spoofing** - For authorized testing environments
54. **COMPLETE** **Packet Fuzzing** — Use `fuzz.mutate(raw, intensity=0.1)` to randomly flip bits in a copy of the supplied bytes.
55. **Rate Limiting** - Control packet send rate (pps, bps)

---

These features would make PacketCats a comprehensive network debugging, analysis, and testing tool suitable for network engineers, security researchers, and developers.

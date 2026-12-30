# PacketCats

## Build

Use Go 1.25.2 or newer and libpcap development headers with CGO enabled.
Run `./build.sh` for dependencies, tests and build. Actions can be combined.

```sh
./build.sh clean test vet build
PREFIX="$HOME/.local" ./build.sh install
./bin/packetcats --help
```

Install defaults to /usr/local/bin and supports DESTDIR for staging.
Clean removes only bin/packetcats. The older repository-root executable
is separate. Use the new binary for these commands.

## Compare firewall ACLs

Copy [the sample plan](examples/firewall.json) and set the destination to
a dedicated lab host. Each plan accepts one private or loopback IP and
1–16 uniquely named cases. Set each expectation to `allow` or `deny`.
TCP and UDP support IPv4 and IPv6. ICMP echo, IGMP and multicast use IPv4.
Choose a group in 239.0.0.0/8 and specify the local interface on each host
that participates in multicast. Only TCP, UDP and multicast take ports.

### Validate and inspect offline

```sh
./bin/packetcats acl examples/firewall.json
./bin/packetcats acl examples/firewall.json --pcap fixtures.pcap
./bin/packetcats decode --script examples/decode_example.star < fixtures.pcap
./bin/packetcats acl examples/firewall.json --pcap - | ./bin/packetcats decode --script examples/decode_example.star
```

The writer creates a new classic raw-IP PCAP with one synthetic packet per
case, documentation source addresses and deterministic timestamps. TCP
represents a single data segment. IGMP represents a v2 membership report.
These files omit Ethernet headers and live session state. Capture actual
traffic separately at both sides of the firewall. The existing Starlark
`pcap.replay` transmits frames through an interface and requires a compatible
link type. Run only trusted scripts.

### Run in an isolated lab

Use the same edited plan on both hosts. On the destination start one
receiver per data case in separate terminals just before the run.
Substitute the correct interface name for en0.

```sh
./bin/packetcats acl examples/firewall.json --receive 'tcp echo'
./bin/packetcats acl examples/firewall.json --receive 'udp echo'
./bin/packetcats acl examples/firewall.json --receive 'group data' --interface en0
```

Each receiver waits up to 60 seconds for one connection or datagram.
TCP and UDP echo the fixed `packetcats-acl` line. Multicast joins the
group and reports receipt without replying. Use dedicated ports and isolate
each run because the marker is shared across cases. Verify the group
destination in the capture. Enable ICMP echo replies on the destination.

On the source run the plan once per product. Save a separate JSON Lines
file for each run.

```sh
./bin/packetcats acl examples/firewall.json --run --interface en0 > baseline.jsonl
```

Checks run sequentially with a one-second gap and a three-second timeout
per unicast check. ICMP uses the system ping command. A verified reply
passes an allow case and fails a deny case. Errors and silence are
inconclusive. The command exits nonzero for any failure or inconclusive
case. Inspect receiver output even when the sender times out.

IGMP requests a one-second membership on the local interface. The OS
selects the version and may suppress duplicate reports. Check the
adjacent router or switch for membership. The multicast case sends one
UDP datagram with TTL 2. Keep the downstream receiver joined for the
delivery test. Both sender results stay inconclusive until you review
independent evidence. The full sample therefore exits nonzero by design.

### Record the comparison

First verify the receivers on a known working path. Repeat each test
with the same topology, rule order and endpoint settings. Record product
and firmware, policy revision, direction, case, receiver observation,
ingress and egress captures, matched rule and final verdict. Confirm
denies with a matching drop log or counter and check the return path
separately. Treat unexpected delivery as a policy failure even if no
reply arrived. Compare performance separately under the same offered load.

## Original design sketch

This is the design for a "packetcats" chasing packets fur nips

Packet generator:
	- IPv4/6
	- TCP v4/6
	- UDP v4/6
	- IGMP
	- ICMP
	- BGP
	- OSPF
	- RIP
	- DNS
	- Ping, traceroute
	- DNS Packet forgery
	- DHCP Packet forgery
	- Rogue DHCP Server
	- Rogue DHCP Server
	- Rogue BGP Route injector POC
Packet capture: RAW,IP,TCP,UDP,IGMP,ICMP
Packet / DPI IdentificationL ip,tcp,udp,i2p,tor,services
Verbosity, logging options
TOML or JSON or YAML output
Support templates and config files


## Offline capture analysis

```sh
packetcats analyze trace.pcapng --filter 'icmp' --initial-ttl 64
packetcats analyze trace.pcap --format json --headers > report.json
packetcats analyze trace.pcap --format timeline
packetcats acl examples/firewall.json --pcap - | packetcats analyze - --format csv
```

The default Markdown table assigns frame numbers after filtering. Use
`udp_stream` to group conversations and `duplicate_of` to find repeated
frames. The analyzer keeps one row per packet in memory. Adding `--headers`
increases report size. YAML and TOML are also available.

ICMPv4 echo reports match requests and replies for round-trip times and
track sequence gaps independently for each direction and echo ID. A late
arrival closes a gap. Filtering, capture drops and reused IDs can affect
these results. Supply the sender's initial TTL only when known to estimate
hop counts.

### Generate request bytes in Starlark

```python
request = http.request("PUT", "https://example.test/items", data="hello", headers={"X-Test": "yes"})
question = dns.question("example.test", type="MX")
print(len(request), len(question))
```

Both functions return bytes without sending traffic. The HTTP result is a
plaintext HTTP/1.1 request even when the URL uses HTTPS.

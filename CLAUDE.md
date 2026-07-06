# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

PacketCats — a Go network toolkit for packet generation, capture, and DPI/protocol identification, driven by an embedded **Starlark** scripting engine. Module path `github.com/afterdarksys/packetcats`. `README.md` holds the original design sketch; `EXPAND.md` lists 50+ planned features. Example Starlark scripts live in `examples/*.star` and `test_*.star`.

## Commands

```bash
./build.sh                        # download deps, run tests if present, build to bin/packetcats
go build -o bin/packetcats ./cmd/packetcats
go run ./cmd/packetcats --help

# Subcommands (Cobra)
./bin/packetcats run <script.star>   # execute a Starlark script
./bin/packetcats generate ...        # packet generation (tls, dnssec, ipv4, ...)
./bin/packetcats decode ...          # decode packets
./bin/packetcats mcp                 # run as an MCP server
```

Tests: `go test ./...` (no `*_test.go` files exist yet, so this is currently a no-op; `build.sh` guards on their presence).

## Architecture

Two layers: a Cobra CLI and a Starlark scripting runtime that exposes packet primitives to `.star` scripts.

- `cmd/packetcats/` — CLI entry (`main.go`, `root.go`) and subcommand files (`run.go`, `generate.go`, `decode.go`, `mcp.go`).
- `pkg/scripting/` — the core. `engine.go` builds the Starlark environment; the other ~16 files each register a module of built-ins into that environment: `packet.go`, `net.go`, `tcpstack.go`, `stream.go`, `http.go`, `dns.go`, `tls.go`, `sip.go`, `rtp.go`, `mail.go`, `tunnel.go`, `encoding.go`, `pcap.go`, `fuzz.go`, `ai.go`, plus `mcp_server.go` for the MCP integration.
- `pkg/capture/`, `pkg/dpi/`, `pkg/generator/` — capture, deep-packet-inspection, and generation helpers used by the scripting layer.
- `internal/config/` — configuration loading (Viper).

To add a scripting capability, add a `pkg/scripting/<feature>.go` that registers built-ins and wire it into `engine.go`. Key deps: `google/gopacket` (packets), `miekg/dns`, `pion/rtp`, `spf13/cobra`+`viper`, `go.starlark.net`.

There is a `skills/packetcats-agent/SKILL.md` and a `.claude/` directory with local settings.

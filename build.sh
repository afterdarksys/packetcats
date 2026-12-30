#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
output=bin/packetcats

usage() {
    cat <<'HELP'
Usage: ./build.sh [action ...]
  all       Download modules, test and build (default)
  deps      Download Go modules
  test      Run all tests
  vet       Run go vet
  build     Build bin/packetcats
  install   Build and install into ${DESTDIR}${PREFIX}/bin (default /usr/local/bin)
  clean     Remove bin/packetcats
  help      Show this help
HELP
}

if (($# == 0)); then set -- all; fi
for action in "$@"; do
    case "$action" in
        all) "$BASH" ./build.sh deps test build ;;
        deps) go mod download ;;
        test) go test ./... ;;
        vet) go vet ./... ;;
        build) mkdir -p bin; go build -o "$output" ./cmd/packetcats ;;
        install)
            "$BASH" ./build.sh build
            dest="${DESTDIR:-}${PREFIX:-/usr/local}/bin"
            mkdir -p "$dest"
            install -m 755 "$output" "$dest/packetcats"
            ;;
        clean) rm -f "$output" ;;
        help|-h|--help) usage ;;
        *) echo "Unknown action: $action" >&2; usage >&2; exit 2 ;;
    esac
done

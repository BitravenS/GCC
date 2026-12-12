#!/usr/bin/env bash
# Passive rolling packet capture on the vulnbox (rules 8.9: passive monitoring is allowed;
# nothing here touches iptables/nftables/interfaces - 8.11).  Needs root only for tcpdump.
#
#   sudo ./capture.sh -p "8080 31337"            # capture the services' ports on the default interface
#   sudo ./capture.sh -i eth0 -p 8080 -d /var/xa -s 30 -k 8
#   ./capture.sh -p 8080 --print                 # only show the command
#
# Capture on the EXTERNAL interface: there the attacker's real source IP is visible. On docker0 / any
# you would see the nginx->app hop (source = proxy container) and every packet twice.
set -euo pipefail
IFACE=""; PORTS=""; DIR="$HOME/xa-captures"; SECS=30; KEEP_HOURS=8; PRINT=0
while [ $# -gt 0 ]; do
  case "$1" in
    -i) IFACE="$2"; shift 2;; -p) PORTS="$2"; shift 2;; -d) DIR="$2"; shift 2;;
    -s) SECS="$2"; shift 2;; -k) KEEP_HOURS="$2"; shift 2;; --print) PRINT=1; shift;;
    -h|--help) sed -n '2,12p' "$0"; exit 0;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[ -n "$PORTS" ] || { echo "give the service ports: -p \"8080 31337\"" >&2; exit 2; }
for p in $PORTS; do [[ "$p" =~ ^[0-9]+$ ]] || { echo "bad port: $p" >&2; exit 2; }; done

default_iface() {
  if command -v ip >/dev/null 2>&1; then ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1
  else route -n get default 2>/dev/null | awk '/interface:/{print $2}'; fi
}
[ -n "$IFACE" ] || IFACE="$(default_iface)"
[ -n "$IFACE" ] || { echo "cannot detect the interface, pass -i" >&2; exit 2; }

FILTER="tcp and ("; first=1
for p in $PORTS; do [ $first = 1 ] || FILTER+=" or "; FILTER+="port $p"; first=0; done; FILTER+=")"
CMD=(tcpdump -i "$IFACE" -n -s 0 -U -G "$SECS" -w "$DIR/%Y%m%d-%H%M%S.pcap" "$FILTER")

if [ "$PRINT" = 1 ]; then printf '%q ' "${CMD[@]}"; echo; exit 0; fi
mkdir -p "$DIR"
echo "capturing $FILTER on $IFACE -> $DIR (new file every ${SECS}s, keeping ${KEEP_HOURS}h)"
( while true; do sleep 300; find "$DIR" -name '*.pcap' -mmin +$((KEEP_HOURS * 60)) -delete; done ) &
CLEAN=$!; trap 'kill $CLEAN 2>/dev/null' EXIT
exec "${CMD[@]}"

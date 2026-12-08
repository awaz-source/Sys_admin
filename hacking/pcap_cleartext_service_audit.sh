#!/usr/bin/env bash
# Passively identify cleartext-service traffic in an authorized packet capture.
# This script reports flow metadata only; it never prints packet payloads or credentials.
#
# Usage:
#   pcap_cleartext_service_audit.sh -r CAPTURE [-o REPORT]
#
# Example:
#   ./pcap_cleartext_service_audit.sh -r lab-traffic.pcapng -o cleartext-flows.tsv
#
# Exit codes: 0 = no candidate flows, 1 = candidate flows found,
#             2 = invalid input or operational failure.

set -o errexit
set -o nounset
set -o pipefail
umask 077

usage() {
  sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

capture=''
output=''
while (($#)); do
  case $1 in
    -r|--read)
      (($# >= 2)) || die "$1 requires a value"
      capture=$2
      shift 2
      ;;
    -o|--output)
      (($# >= 2)) || die "$1 requires a value"
      output=$2
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n $capture ]] || die "--read is required"
[[ -f $capture && -r $capture ]] || die "capture is not a readable file: $capture"
for command_name in awk cat date dirname install mktemp sort tr tshark; do
  command -v "$command_name" >/dev/null 2>&1 || die "required command not found: $command_name"
done
if [[ -n $output ]]; then
  output_dir=$(dirname -- "$output")
  [[ -d $output_dir ]] || die "output directory does not exist: $output_dir"
  [[ ! -e $output ]] || die "refusing to overwrite existing output: $output"
fi

tmpdir=$(mktemp -d)
trap 'rm -rf -- "$tmpdir"' EXIT
flows="$tmpdir/flows.txt"
report="$tmpdir/report.tsv"

# Validate the file before running the full display filter. A capture with zero
# packets is still valid and produces an empty result.
tshark -n -r "$capture" -c 1 >/dev/null 2>"$tmpdir/validation.err" || {
  message=$(tr '\n\r\t' '   ' <"$tmpdir/validation.err")
  die "tshark could not read the capture: ${message:-unknown error}"
}

display_filter='tcp.port == 20 || tcp.port == 21 || tcp.port == 23 || tcp.port == 25 || tcp.port == 80 || tcp.port == 110 || tcp.port == 143 || tcp.port == 389 || tcp.port == 587 || tcp.port == 8080 || udp.port == 69 || udp.port == 514'

tshark -n -r "$capture" -Y "$display_filter" -T fields \
  -E separator='|' -E occurrence=f \
  -e frame.time_epoch \
  -e ip.src -e ipv6.src -e tcp.srcport -e udp.srcport \
  -e ip.dst -e ipv6.dst -e tcp.dstport -e udp.dstport \
  >"$flows" 2>"$tmpdir/tshark.err" || {
    message=$(tr '\n\r\t' '   ' <"$tmpdir/tshark.err")
    die "tshark analysis failed: ${message:-unknown error}"
  }

awk -F '|' '
  function service_for(port, proto) {
    if (proto == "UDP" && port == 69) return "TFTP"
    if (proto == "UDP" && port == 514) return "SYSLOG"
    if (port == 20 || port == 21) return "FTP"
    if (port == 23) return "TELNET"
    if (port == 25 || port == 587) return "SMTP_REVIEW"
    if (port == 80 || port == 8080) return "HTTP"
    if (port == 110) return "POP3"
    if (port == 143) return "IMAP"
    if (port == 389) return "LDAP"
    return "UNKNOWN"
  }
  function watched(port, proto) { return service_for(port, proto) != "UNKNOWN" }
  {
    timestamp=$1
    src=($2 != "" ? $2 : $3)
    dst=($6 != "" ? $6 : $7)
    if ($4 != "" || $8 != "") {
      proto="TCP"; sport=$4; dport=$8
    } else {
      proto="UDP"; sport=$5; dport=$9
    }
    if (src == "" || dst == "" || timestamp == "") next
    if (watched(dport, proto)) {
      service=service_for(dport, proto)
    } else if (watched(sport, proto)) {
      service=service_for(sport, proto)
    } else next
    key=proto SUBSEP src SUBSEP sport SUBSEP dst SUBSEP dport SUBSEP service
    count[key]++
    if (!(key in first) || timestamp < first[key]) first[key]=timestamp
    if (!(key in last) || timestamp > last[key]) last[key]=timestamp
  }
  END {
    for (key in count) {
      split(key, fields, SUBSEP)
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", \
        fields[6], fields[1], fields[2], fields[3], fields[4], fields[5], \
        count[key], first[key], last[key]
    }
  }
' "$flows" | sort -t $'\t' -k1,1 -k3,3 -k5,5 >"$tmpdir/aggregated.tsv"

flow_count=$(awk 'END {print NR + 0}' "$tmpdir/aggregated.tsv")
packet_count=$(awk -F '\t' '{total += $7} END {print total + 0}' "$tmpdir/aggregated.tsv")
{
  printf '# Passive cleartext-service audit\n'
  printf '# generated_utc=%s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
  printf '# capture=%s\n' "$capture"
  printf '# Review SMTP_REVIEW because ports 25/587 may negotiate TLS with STARTTLS.\n'
  printf 'SERVICE\tPROTOCOL\tSOURCE\tSOURCE_PORT\tDESTINATION\tDESTINATION_PORT\tPACKETS\tFIRST_EPOCH\tLAST_EPOCH\n'
  cat "$tmpdir/aggregated.tsv"
  printf '# summary flows=%d packets=%d\n' "$flow_count" "$packet_count"
} >"$report"

if [[ -n $output ]]; then
  install -m 600 "$report" "$output"
  printf 'Saved report: %s\n' "$output"
else
  cat "$report"
fi

((flow_count == 0)) || exit 1

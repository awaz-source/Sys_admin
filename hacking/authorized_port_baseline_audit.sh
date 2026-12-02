#!/usr/bin/env bash
# Compare one authorized host's open TCP ports with an approved baseline.
# Use only against systems you own or have explicit permission to test.
#
# Usage:
#   authorized_port_baseline_audit.sh -t TARGET -a ALLOWED_PORTS [-p SCAN_PORTS] [-o REPORT]
#
# Examples:
#   authorized_port_baseline_audit.sh -t 192.0.2.10 -a 22,443
#   authorized_port_baseline_audit.sh -t lab.example.test -a 22,80,443 -p 1-1024 -o report.txt
#
# TARGET must be one hostname or IP address; ranges and CIDR notation are rejected.
# ALLOWED_PORTS is a comma-separated list. SCAN_PORTS accepts numbers, commas,
# and ranges (default: 1-1024). Exit codes: 0 baseline matched; 1 unexpected
# open ports found; 2 invalid input, unreachable target, or scan failure.

set -uo pipefail
umask 077

usage() {
  sed -n '2,15s/^# \{0,1\}//p' "$0"
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

target=''
allowed_ports=''
scan_ports='1-1024'
output=''
while getopts ':t:a:p:o:h' option; do
  case "$option" in
    t) target=$OPTARG ;;
    a) allowed_ports=$OPTARG ;;
    p) scan_ports=$OPTARG ;;
    o) output=$OPTARG ;;
    h) usage; exit 0 ;;
    :) die "-$OPTARG requires an argument" ;;
    \?) die "unknown option: -$OPTARG" ;;
  esac
done
shift $((OPTIND - 1))
(( $# == 0 )) || die 'unexpected positional arguments'

[[ $target =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*$ ]] || die 'TARGET must be one hostname or IP address'
[[ ! $target =~ ^[0-9.]+-[0-9]+$ ]] || die 'TARGET cannot contain an address range'
[[ -n $allowed_ports ]] || die 'approved ports are required (-a ALLOWED_PORTS)'
[[ $scan_ports =~ ^[0-9,-]+$ ]] || die 'SCAN_PORTS may contain only numbers, commas, and hyphens'

declare -A allowed=()
IFS=',' read -r -a allowed_list <<<"$allowed_ports"
for port in "${allowed_list[@]}"; do
  [[ $port =~ ^[0-9]+$ ]] || die "invalid approved port: $port"
  (( port >= 1 && port <= 65535 )) || die "approved port outside 1-65535: $port"
  allowed["$port"]=1
done

for command in awk cat chmod cp date dirname grep mktemp nmap rm sort; do
  command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
done

work_dir=$(mktemp -d) || die 'could not create temporary directory'
trap 'rm -rf -- "$work_dir"' EXIT
scan_file=$work_dir/nmap.gnmap
rows_file=$work_dir/rows
report_file=$work_dir/report

if ! nmap -Pn -n --open -sT -p "$scan_ports" -oG - "$target" >"$scan_file"; then
  die 'nmap scan failed'
fi
grep -q 'Status: Down' "$scan_file" && die 'target was reported down'
if ! grep -q 'Status: Up' "$scan_file" && ! grep -q 'Ports:' "$scan_file"; then
  die 'nmap did not confirm that the target was reachable'
fi

awk '
  /Ports:/ {
    ports = $0
    sub(/^.*Ports: /, "", ports)
    sub(/[[:space:]]+Ignored State:.*$/, "", ports)
    count = split(ports, entries, /,[[:space:]]*/)
    for (i = 1; i <= count; i++) {
      split(entries[i], fields, "/")
      if (fields[2] == "open" && fields[3] == "tcp") {
        service = fields[5]
        if (service == "") service = "unknown"
        print fields[1] "\t" service
      }
    }
  }
' "$scan_file" | sort -t $'\t' -k1,1n -u >"$rows_file" || die 'could not parse nmap output'

unexpected=0
total=0
classified_file=$work_dir/classified
: >"$classified_file"
while IFS=$'\t' read -r port service; do
  [[ -n $port ]] || continue
  ((total += 1))
  status='ALLOWED'
  if [[ -z ${allowed["$port"]+present} ]]; then
    status='UNEXPECTED'
    ((unexpected += 1))
  fi
  printf '%s\t%s\t%s\n' "$status" "$port" "$service" >>"$classified_file"
done <"$rows_file"

{
  printf 'Authorized TCP port baseline audit\n'
  printf 'Generated: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf 'Target: %s\n' "$target"
  printf 'Scan ports: %s\n' "$scan_ports"
  printf 'Approved ports: %s\n\n' "$allowed_ports"
  printf '%-12s %-7s %s\n' 'STATUS' 'PORT' 'SERVICE'
  printf '%-12s %-7s %s\n' '------------' '-------' '-------'
  while IFS=$'\t' read -r status port service; do
    printf '%-12s %-7s %s\n' "$status" "$port" "$service"
  done <"$classified_file"
  printf '\nSummary: %d open TCP port(s); %d unexpected\n' "$total" "$unexpected"
  if (( unexpected > 0 )); then
    printf 'Triage: verify service ownership, exposure requirements, and firewall policy.\n'
  fi
} >"$report_file"

if [[ -n $output ]]; then
  output_dir=$(dirname -- "$output")
  [[ -d $output_dir ]] || die "output directory does not exist: $output_dir"
  cp -- "$report_file" "$output" || die "could not write report: $output"
  chmod 600 -- "$output" || die "could not secure report permissions: $output"
else
  cat "$report_file"
fi

(( unexpected == 0 ))

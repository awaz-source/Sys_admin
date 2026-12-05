#!/usr/bin/env bash
# Summarize denied network traffic from UFW, iptables, and nftables text logs.
#
# Usage:
#   firewall_drop_report.sh [-f LOG]... [-m MARKER_REGEX] [-n TOP] [-o REPORT]
#
# Options:
#   -f LOG           Log file to inspect; repeat for multiple files. When omitted,
#                    readable kern.log, syslog, and messages files are used.
#   -m MARKER_REGEX  Extended regex identifying deny records
#                    (default: UFW BLOCK|UFW DENY|DROP|REJECT|DENIED).
#   -n TOP           Number of source and destination-port summaries (default: 10).
#   -o REPORT        Save the report with mode 600 instead of printing it.
#   -h               Show this help.
#
# Exit codes: 0 no deny records; 1 deny records found; 2 invalid input or parse error.

set -uo pipefail
umask 077

usage() {
  sed -n '2,16s/^# \{0,1\}//p' "$0"
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

declare -a log_files=()
marker_regex='UFW BLOCK|UFW DENY|DROP|REJECT|DENIED'
top_count=10
output=''
while getopts ':f:m:n:o:h' option; do
  case "$option" in
    f) log_files+=("$OPTARG") ;;
    m) marker_regex=$OPTARG ;;
    n) top_count=$OPTARG ;;
    o) output=$OPTARG ;;
    h) usage; exit 0 ;;
    :) die "-$OPTARG requires an argument" ;;
    \?) die "unknown option: -$OPTARG" ;;
  esac
done
shift $((OPTIND - 1))
(( $# == 0 )) || die 'unexpected positional arguments'
[[ -n $marker_regex ]] || die 'MARKER_REGEX cannot be empty'
[[ $top_count =~ ^[0-9]+$ ]] && (( top_count >= 1 && top_count <= 100 )) || \
  die 'TOP must be an integer from 1 to 100'

if (( ${#log_files[@]} == 0 )); then
  for candidate in /var/log/kern.log /var/log/syslog /var/log/messages; do
    [[ -r $candidate ]] && log_files+=("$candidate")
  done
fi
(( ${#log_files[@]} > 0 )) || die 'no readable logs found; specify one with -f LOG'
for path in "${log_files[@]}"; do
  [[ -f $path && -r $path ]] || die "log is not a readable regular file: $path"
done

for command in awk cat chmod cp date dirname mktemp rm sort uniq; do
  command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
done

work_dir=$(mktemp -d) || die 'could not create temporary directory'
trap 'rm -rf -- "$work_dir"' EXIT
rows_file=$work_dir/rows
source_summary=$work_dir/sources
port_summary=$work_dir/ports
report_file=$work_dir/report

if ! awk -v marker="$marker_regex" '
  function field(key, line, token) {
    token = key "=[^ ]+"
    if (match(line, token)) {
      token = substr(line, RSTART, RLENGTH)
      sub("^[^=]*=", "", token)
      return token
    }
    return "-"
  }
  $0 ~ marker && $0 ~ /SRC=/ && $0 ~ /DST=/ {
    source = field("SRC", $0)
    destination = field("DST", $0)
    source_port = field("SPT", $0)
    destination_port = field("DPT", $0)
    protocol = field("PROTO", $0)
    interface = field("IN", $0)
    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s:%d\n", \
      protocol, source, source_port, destination, destination_port, interface, FILENAME, FNR
  }
' "${log_files[@]}" | sort -t $'\t' -k2,2 -k5,5n >"$rows_file"; then
  die 'could not parse firewall logs'
fi

total=$(awk 'END { print NR + 0 }' "$rows_file")
awk -F '\t' '{ print $2 }' "$rows_file" | sort | uniq -c | sort -k1,1nr -k2,2 >"$source_summary" || \
  die 'could not summarize source addresses'
awk -F '\t' '$5 != "-" { print $1 "/" $5 }' "$rows_file" | sort | uniq -c | sort -k1,1nr -k2,2 >"$port_summary" || \
  die 'could not summarize destination ports'

{
  printf 'Firewall deny report\n'
  printf 'Generated: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf 'Marker regex: %s\n' "$marker_regex"
  printf 'Logs:'
  printf ' %s' "${log_files[@]}"
  printf '\n\n'

  printf 'Top source addresses\n'
  rank=0
  while read -r count value; do
    ((rank += 1))
    (( rank <= top_count )) || break
    printf '  %-6s %s\n' "$count" "$value"
  done <"$source_summary"
  (( total > 0 )) || printf '  none\n'

  printf '\nTop destination ports\n'
  rank=0
  while read -r count value; do
    ((rank += 1))
    (( rank <= top_count )) || break
    printf '  %-6s %s\n' "$count" "$value"
  done <"$port_summary"
  [[ -s $port_summary ]] || printf '  none\n'

  printf '\n%-7s %-39s %-7s %-39s %-7s %-10s %s\n' \
    'PROTO' 'SOURCE' 'SPORT' 'DESTINATION' 'DPORT' 'INTERFACE' 'LOG:LINE'
  printf '%-7s %-39s %-7s %-39s %-7s %-10s %s\n' \
    '-------' '---------------------------------------' '-------' '---------------------------------------' '-------' '----------' '--------'
  while IFS=$'\t' read -r protocol source sport destination dport interface location; do
    printf '%-7s %-39s %-7s %-39s %-7s %-10s %s\n' \
      "$protocol" "$source" "$sport" "$destination" "$dport" "$interface" "$location"
  done <"$rows_file"
  printf '\nSummary: %d denied packet record(s)\n' "$total"
} >"$report_file"

if [[ -n $output ]]; then
  output_dir=$(dirname -- "$output")
  [[ -d $output_dir ]] || die "output directory does not exist: $output_dir"
  cp -- "$report_file" "$output" || die "could not write report: $output"
  chmod 600 -- "$output" || die "could not secure report permissions: $output"
else
  cat "$report_file"
fi

(( total == 0 ))

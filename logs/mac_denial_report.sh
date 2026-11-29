#!/usr/bin/env bash
# Report SELinux and AppArmor access denials from local text log files.
#
# Usage:
#   mac_denial_report.sh [-f LOG]... [-o REPORT]
#
# Options:
#   -f LOG      Log file to inspect; repeat for multiple files. When omitted,
#               readable audit.log, syslog, and messages files are used.
#   -o REPORT   Save the report with mode 600 instead of printing it.
#   -h          Show this help.
#
# Exit codes: 0 no denials; 1 one or more denials; 2 invalid input or parse error.
# Review findings before changing policy: denials may represent either blocked
# attacks or legitimate applications that need a narrowly scoped policy update.

set -uo pipefail
umask 077

usage() {
  sed -n '2,13s/^# \{0,1\}//p' "$0"
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

declare -a log_files=()
output=''
while getopts ':f:o:h' option; do
  case "$option" in
    f) log_files+=("$OPTARG") ;;
    o) output=$OPTARG ;;
    h) usage; exit 0 ;;
    :) die "-$OPTARG requires an argument" ;;
    \?) die "unknown option: -$OPTARG" ;;
  esac
done
shift $((OPTIND - 1))
(( $# == 0 )) || die 'unexpected positional arguments'

if (( ${#log_files[@]} == 0 )); then
  for candidate in /var/log/audit/audit.log /var/log/syslog /var/log/messages; do
    [[ -r $candidate ]] && log_files+=("$candidate")
  done
fi
(( ${#log_files[@]} > 0 )) || die 'no readable logs found; specify one with -f LOG'
for path in "${log_files[@]}"; do
  [[ -f $path && -r $path ]] || die "log is not a readable regular file: $path"
done

for command in awk cat chmod cp date dirname mktemp rm sort; do
  command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
done

work_dir=$(mktemp -d) || die 'could not create temporary directory'
trap 'rm -rf -- "$work_dir"' EXIT
rows_file=$work_dir/rows
report_file=$work_dir/report

if ! awk '
  function quoted(key, line, token) {
    token = key "=\"[^\"]*\""
    if (match(line, token)) {
      token = substr(line, RSTART, RLENGTH)
      sub("^[^=]*=\"", "", token)
      sub("\"$", "", token)
      return token
    }
    return "-"
  }
  function bare(key, line, token) {
    token = key "=[^ ]+"
    if (match(line, token)) {
      token = substr(line, RSTART, RLENGTH)
      sub("^[^=]*=", "", token)
      return token
    }
    return "-"
  }
  function clean(value) {
    gsub(/\t/, " ", value)
    gsub(/[[:cntrl:]]/, " ", value)
    return value
  }
  /avc:[[:space:]]+denied/ {
    process = quoted("comm", $0)
    if (process == "-") process = quoted("exe", $0)
    action = "-"
    if (match($0, /\{[^}]+\}/)) {
      action = substr($0, RSTART + 1, RLENGTH - 2)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", action)
    }
    class = bare("tclass", $0)
    printf "SELINUX\t%s\t%s\t%s\t%s:%d\t%.180s\n", process, action, class, FILENAME, FNR, clean($0)
    next
  }
  /apparmor="DENIED"/ {
    process = quoted("comm", $0)
    if (process == "-") process = quoted("profile", $0)
    action = quoted("operation", $0)
    class = quoted("name", $0)
    printf "APPARMOR\t%s\t%s\t%s\t%s:%d\t%.180s\n", process, action, class, FILENAME, FNR, clean($0)
  }
' "${log_files[@]}" | sort -t $'\t' -k1,1 -k2,2 >"$rows_file"; then
  die 'could not parse log files'
fi

total=$(awk 'END { print NR + 0 }' "$rows_file")
selinux=$(awk -F '\t' '$1 == "SELINUX" { count++ } END { print count + 0 }' "$rows_file")
apparmor=$(awk -F '\t' '$1 == "APPARMOR" { count++ } END { print count + 0 }' "$rows_file")

{
  printf 'Mandatory access control denial report\n'
  printf 'Generated: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf 'Logs:'
  printf ' %s' "${log_files[@]}"
  printf '\n\n'
  printf '%-9s %-18s %-18s %-24s %-30s %s\n' \
    'FRAMEWORK' 'PROCESS' 'ACTION' 'TARGET/CLASS' 'SOURCE' 'EVENT'
  printf '%-9s %-18s %-18s %-24s %-30s %s\n' \
    '---------' '------------------' '------------------' '------------------------' '------------------------------' '-----'
  while IFS=$'\t' read -r framework process action target source event; do
    printf '%-9s %-18.18s %-18.18s %-24.24s %-30.30s %s\n' \
      "$framework" "$process" "$action" "$target" "$source" "$event"
  done <"$rows_file"
  printf '\nSummary: %d denial(s); %d SELinux; %d AppArmor\n' "$total" "$selinux" "$apparmor"
  if (( total > 0 )); then
    printf 'Triage: verify the process, target, package ownership, and expected policy before remediation.\n'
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

(( total == 0 ))

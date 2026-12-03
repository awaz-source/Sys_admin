#!/usr/bin/env bash
# Hunt Bash and Zsh history files for high-signal suspicious command patterns.
#
# Usage:
#   shell_history_anomaly_hunt.sh [-r ROOT] [-o REPORT]
#
# Options:
#   -r ROOT     Alternate filesystem root to inspect (default: /).
#   -o REPORT   Save the report with mode 600 instead of printing it.
#   -h          Show this help.
#
# The hunt detects download-and-execute pipelines, reverse-shell patterns,
# history clearing, encoded execution, and privileged-bit/capability changes.
# It redacts common secret assignments and hashes each original command for
# evidence correlation. Validate every result in context; administration and
# lab activity can match these patterns. Exit codes: 0 clean; 1 findings; 2 error.

set -uo pipefail
umask 077

usage() {
  sed -n '2,16s/^# \{0,1\}//p' "$0"
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

scan_root='/'
output=''
while getopts ':r:o:h' option; do
  case "$option" in
    r) scan_root=$OPTARG ;;
    o) output=$OPTARG ;;
    h) usage; exit 0 ;;
    :) die "-$OPTARG requires an argument" ;;
    \?) die "unknown option: -$OPTARG" ;;
  esac
done
shift $((OPTIND - 1))
(( $# == 0 )) || die 'unexpected positional arguments'
[[ -d $scan_root ]] || die "scan root is not a directory: $scan_root"

for command in cat chmod cp date dirname find mktemp rm sed sha256sum sort; do
  command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
done

work_dir=$(mktemp -d) || die 'could not create temporary directory'
trap 'rm -rf -- "$work_dir"' EXIT
history_files=$work_dir/history-files
findings_file=$work_dir/findings
report_file=$work_dir/report
: >"$history_files"
: >"$findings_file"

for relative in home root; do
  directory=${scan_root%/}/$relative
  if [[ -d $directory ]]; then
    find "$directory" -xdev -type f \( -name .bash_history -o -name .zsh_history \) -print0 \
      >>"$history_files" || die "could not inspect history directory: $directory"
  fi
done

display_path() {
  local path=$1
  if [[ $scan_root == '/' ]]; then
    printf '%s' "$path"
  else
    printf '/%s' "${path#"${scan_root%/}"/}"
  fi
}

classify_command() {
  local command_text=$1
  if [[ $command_text =~ (curl|wget)[^|]*\|[[:space:]]*(sh|bash|zsh)([[:space:]]|$) ]]; then
    printf 'DOWNLOAD_EXEC'
  elif [[ $command_text =~ /dev/(tcp|udp)/ ]] || \
       [[ $command_text =~ (^|[[:space:]])(nc|ncat|netcat)[[:space:]].*(-e|--exec)([[:space:]]|$) ]] || \
       [[ $command_text =~ (^|[[:space:]])bash[[:space:]]+-i([[:space:]]|$) ]]; then
    printf 'REVERSE_SHELL'
  elif [[ $command_text =~ history[[:space:]]+-c ]] || \
       [[ $command_text =~ unset[[:space:]]+HISTFILE ]] || \
       [[ $command_text =~ rm[[:space:]].*(\.bash_history|\.zsh_history) ]]; then
    printf 'HISTORY_EVASION'
  elif [[ $command_text =~ base64[[:space:]].*(-d|--decode).*[|][[:space:]]*(sh|bash|zsh) ]]; then
    printf 'ENCODED_EXEC'
  elif [[ $command_text =~ chmod[[:space:]].*(u\+s|[2467][0-7]{3}) ]] || \
       [[ $command_text =~ setcap[[:space:]].*cap_(setuid|setgid|sys_admin) ]]; then
    printf 'PRIVILEGE_CHANGE'
  fi
}

file_count=0
finding_count=0
zsh_extended_pattern='^:[[:space:]][0-9]+:[0-9]+;(.*)$'
while IFS= read -r -d '' history_path; do
  ((file_count += 1))
  line_number=0
  while IFS= read -r line || [[ -n $line ]]; do
    ((line_number += 1))
    [[ -n $line ]] || continue
    command_text=$line
    if [[ $command_text =~ $zsh_extended_pattern ]]; then
      command_text=${BASH_REMATCH[1]}
    fi
    category=$(classify_command "$command_text")
    [[ -n $category ]] || continue

    ((finding_count += 1))
    checksum=$(printf '%s' "$command_text" | sha256sum)
    digest=${checksum%% *}
    preview=$(printf '%s' "$command_text" | sed -E \
      's/((password|passwd|token|secret|api[_-]?key)[ =:]+)[^[:space:]]+/\1<redacted>/Ig')
    preview=${preview//$'\t'/ }
    preview=${preview//$'\r'/ }
    preview=${preview//$'\n'/ }
    printf '%s\t%s\t%s\t%s\t%.180s\n' \
      "$category" "$(display_path "$history_path")" "$line_number" "$digest" "$preview" >>"$findings_file"
  done <"$history_path"
done <"$history_files"

sort -t $'\t' -k1,1 -k2,2 -k3,3n "$findings_file" -o "$findings_file" || die 'could not sort findings'

{
  printf 'Shell history anomaly hunt\n'
  printf 'Generated: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf 'Scan root: %s\n\n' "$scan_root"
  printf '%-18s %-32s %-6s %-64s %s\n' 'CATEGORY' 'SOURCE' 'LINE' 'SHA256' 'REDACTED COMMAND'
  printf '%-18s %-32s %-6s %-64s %s\n' '------------------' '--------------------------------' '------' '----------------------------------------------------------------' '----------------'
  while IFS=$'\t' read -r category source line_number digest preview; do
    printf '%-18s %-32s %-6s %-64s %s\n' "$category" "$source" "$line_number" "$digest" "$preview"
  done <"$findings_file"
  printf '\nSummary: %d history file(s) inspected; %d finding(s)\n' "$file_count" "$finding_count"
  if (( finding_count > 0 )); then
    printf 'Triage: correlate hashes, users, process activity, downloads, and authentication logs.\n'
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

(( finding_count == 0 ))

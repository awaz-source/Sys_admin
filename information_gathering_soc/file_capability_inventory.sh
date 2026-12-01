#!/usr/bin/env bash
# Inventory Linux file capabilities and highlight high-impact privilege grants.
#
# Usage:
#   file_capability_inventory.sh [-r ROOT] [-H] [-o REPORT]
#
# Options:
#   -r ROOT     Filesystem tree to inspect (default: /).
#   -H          Skip SHA-256 hashing for faster collection.
#   -o REPORT   Save the report with mode 600 instead of printing it.
#   -h          Show this help.
#
# HIGH findings include capabilities commonly useful for privilege escalation,
# process inspection, or broad system control. REVIEW entries are not inherently
# malicious; compare every result with the owning package and approved baseline.
# Exit codes: 0 no high-impact grants; 1 high-impact grants found; 2 collection error.

set -uo pipefail
umask 077

usage() {
  sed -n '2,15s/^# \{0,1\}//p' "$0"
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

scan_root='/'
hash_files=1
output=''
while getopts ':r:Ho:h' option; do
  case "$option" in
    r) scan_root=$OPTARG ;;
    H) hash_files=0 ;;
    o) output=$OPTARG ;;
    h) usage; exit 0 ;;
    :) die "-$OPTARG requires an argument" ;;
    \?) die "unknown option: -$OPTARG" ;;
  esac
done
shift $((OPTIND - 1))
(( $# == 0 )) || die 'unexpected positional arguments'
[[ -d $scan_root ]] || die "scan root is not a directory: $scan_root"

for command in awk cat chmod cp date dirname getcap mktemp rm sort stat; do
  command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
done
if (( hash_files == 1 )); then
  command -v sha256sum >/dev/null 2>&1 || die 'required command not found: sha256sum'
fi

work_dir=$(mktemp -d) || die 'could not create temporary directory'
trap 'rm -rf -- "$work_dir"' EXIT
raw_file=$work_dir/raw
rows_file=$work_dir/rows
report_file=$work_dir/report

if ! getcap -r -- "$scan_root" >"$raw_file"; then
  die "getcap could not inspect: $scan_root"
fi

high_count=0
total=0
: >"$rows_file"
while IFS= read -r line || [[ -n $line ]]; do
  [[ -n $line ]] || continue
  path=${line% *}
  capabilities=${line##* }
  [[ -f $path ]] || die "getcap returned a missing or non-regular path: $path"

  if [[ $scan_root == '/' ]]; then
    display_path=$path
  else
    display_path=/${path#"${scan_root%/}"/}
  fi

  severity='REVIEW'
  if [[ $capabilities =~ cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|sys_rawio|chown|fowner) ]]; then
    severity='HIGH'
    ((high_count += 1))
  fi
  ((total += 1))

  mode=$(stat -c '%a' -- "$path") || die "could not read mode: $path"
  owner=$(stat -c '%U:%G' -- "$path") || die "could not read ownership: $path"
  digest='skipped'
  if (( hash_files == 1 )); then
    checksum=$(sha256sum -- "$path") || die "could not hash: $path"
    digest=${checksum%% *}
  fi

  clean_path=${display_path//$'\t'/ }
  clean_path=${clean_path//$'\n'/ }
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$severity" "$mode" "$owner" "$clean_path" "$capabilities" "$digest" >>"$rows_file"
done <"$raw_file"

sort -t $'\t' -k1,1 -k4,4 "$rows_file" -o "$rows_file" || die 'could not sort results'

{
  printf 'Linux file capability inventory\n'
  printf 'Generated: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf 'Scan root: %s\n' "$scan_root"
  printf 'SHA-256: %s\n\n' "$([[ $hash_files -eq 1 ]] && printf enabled || printf skipped)"
  printf '%-8s %-6s %-18s %s\n' 'SEVERITY' 'MODE' 'OWNER:GROUP' 'PATH | CAPABILITIES | SHA256'
  printf '%-8s %-6s %-18s %s\n' '--------' '------' '------------------' '----------------------------'
  while IFS=$'\t' read -r severity mode owner path capabilities digest; do
    printf '%-8s %-6s %-18s %s | %s | %s\n' \
      "$severity" "$mode" "$owner" "$path" "$capabilities" "$digest"
  done <"$rows_file"
  printf '\nSummary: %d file(s) with capabilities; %d high-impact grant(s)\n' "$total" "$high_count"
  if (( high_count > 0 )); then
    printf 'Triage: verify package ownership, expected hashes, business need, and recent changes.\n'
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

(( high_count == 0 ))

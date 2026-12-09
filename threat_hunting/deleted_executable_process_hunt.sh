#!/usr/bin/env bash
# Hunt for running Linux processes whose executable was deleted or uses memfd.
#
# Usage:
#   deleted_executable_process_hunt.sh [-p PROC_ROOT] [-a ALLOW_REGEX] [-o REPORT]
#
# Examples:
#   sudo ./deleted_executable_process_hunt.sh -o /var/tmp/deleted-processes.tsv
#   ./deleted_executable_process_hunt.sh -a '^/usr/bin/agent'
#
# Exit codes: 0 = no findings, 1 = findings detected,
#             2 = invalid input or operational error.

set -o errexit
set -o nounset
set -o pipefail
umask 077

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

proc_root=/proc
allow_regex=''
output=''
while (($#)); do
  case $1 in
    -p|--proc-root)
      (($# >= 2)) || die "$1 requires a value"
      proc_root=$2
      shift 2
      ;;
    -a|--allow-regex)
      (($# >= 2)) || die "$1 requires a value"
      allow_regex=$2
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

[[ -d $proc_root ]] || die "proc root is not a directory: $proc_root"
for command_name in awk cat date dirname getent grep install mktemp readlink sed sort; do
  command -v "$command_name" >/dev/null 2>&1 || die "required command not found: $command_name"
done
if [[ -n $output ]]; then
  output_dir=$(dirname -- "$output")
  [[ -d $output_dir ]] || die "output directory does not exist: $output_dir"
  [[ ! -e $output ]] || die "refusing to overwrite existing output: $output"
fi
if [[ -n $allow_regex ]]; then
  if [[ '' =~ $allow_regex ]]; then
    regex_status=0
  else
    regex_status=$?
  fi
  [[ $regex_status -ne 2 ]] || die "invalid allow-list regular expression"
fi

tmpdir=$(mktemp -d)
trap 'rm -rf -- "$tmpdir"' EXIT
rows="$tmpdir/rows.tsv"
: >"$rows"

sanitize() {
  local value=$1
  value=${value//$'\t'/ }
  value=${value//$'\r'/ }
  value=${value//$'\n'/ }
  printf '%s' "$value"
}

scanned=0
unreadable=0
allowed=0
findings=0
shopt -s nullglob
for process_dir in "$proc_root"/[0-9]*; do
  pid=${process_dir##*/}
  [[ $pid =~ ^[0-9]+$ && -d $process_dir ]] || continue
  ((scanned += 1))

  exe_link="$process_dir/exe"
  executable=$(readlink -- "$exe_link" 2>/dev/null || true)
  if [[ -z $executable ]]; then
    ((unreadable += 1))
    continue
  fi
  [[ $executable == *' (deleted)'* || $executable == *'memfd:'* ]] || continue

  if [[ -n $allow_regex ]] && grep -Eq -- "$allow_regex" <<<"$executable"; then
    ((allowed += 1))
    continue
  fi

  uid='unknown'
  if [[ -r $process_dir/status ]]; then
    uid=$(awk '$1 == "Uid:" {print $2; exit}' "$process_dir/status")
    [[ -n $uid ]] || uid='unknown'
  fi
  username=$uid
  if [[ $uid =~ ^[0-9]+$ ]]; then
    resolved_user=$(getent passwd "$uid" | awk -F: 'NR == 1 {print $1}' || true)
    [[ -z $resolved_user ]] || username=$resolved_user
  fi
  comm='unknown'
  if [[ -r $process_dir/comm ]]; then
    IFS= read -r comm <"$process_dir/comm" || true
    [[ -n $comm ]] || comm='unknown'
  fi

  severity=MEDIUM
  finding=DELETED_EXECUTABLE
  if [[ $executable == *'memfd:'* ]]; then
    severity=HIGH
    finding=MEMFD_EXECUTABLE
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$severity" "$finding" "$pid" "$(sanitize "$uid")" \
    "$(sanitize "$username")" "$(sanitize "$comm")" "$(sanitize "$executable")" >>"$rows"
  ((findings += 1))
done

sort -t $'\t' -k1,1 -k3,3n -o "$rows" "$rows"
report="$tmpdir/report.tsv"
{
  printf '# Deleted executable process hunt\n'
  printf '# generated_utc=%s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
  printf '# proc_root=%s\n' "$proc_root"
  printf '# Deleted executables may be benign after upgrades; investigate before containment.\n'
  printf 'SEVERITY\tFINDING\tPID\tUID\tUSER\tPROCESS\tEXECUTABLE\n'
  cat "$rows"
  printf '# summary scanned=%d findings=%d allowed=%d unreadable=%d\n' \
    "$scanned" "$findings" "$allowed" "$unreadable"
} >"$report"

if [[ -n $output ]]; then
  install -m 600 "$report" "$output"
  printf 'Saved report: %s\n' "$output"
else
  cat "$report"
fi

((findings == 0)) || exit 1

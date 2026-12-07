#!/usr/bin/env bash
# Inventory SSH authorized keys without exposing public-key material.
#
# Usage:
#   ssh_authorized_keys_inventory.sh [-p PASSWD_FILE] [-o REPORT] [--include-system]
#
# Examples:
#   sudo ./ssh_authorized_keys_inventory.sh -o /var/tmp/ssh-key-inventory.tsv
#   ./ssh_authorized_keys_inventory.sh -p ./test-passwd --include-system
#
# The report contains key fingerprints, account/file metadata, and permission
# findings. Exit codes: 0 = completed, 1 = completed with findings,
# 2 = invalid input or an operational error.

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

passwd_file=/etc/passwd
output=''
include_system=0

while (($#)); do
  case $1 in
    -p|--passwd-file)
      (($# >= 2)) || die "$1 requires a value"
      passwd_file=$2
      shift 2
      ;;
    -o|--output)
      (($# >= 2)) || die "$1 requires a value"
      output=$2
      shift 2
      ;;
    --include-system)
      include_system=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -r $passwd_file ]] || die "cannot read passwd file: $passwd_file"
for command_name in awk cat date dirname install mktemp ssh-keygen stat tr; do
  command -v "$command_name" >/dev/null 2>&1 || die "required command not found: $command_name"
done

tmpdir=$(mktemp -d)
trap 'rm -rf -- "$tmpdir"' EXIT
report_tmp="$tmpdir/report.tsv"
findings=0
accounts=0
keys=0

sanitize() {
  local value=$1
  value=${value//$'\t'/ }
  value=${value//$'\r'/ }
  value=${value//$'\n'/ }
  printf '%s' "$value"
}

record_finding() {
  local account=$1 path=$2 detail=$3
  printf 'FINDING\t%s\t%s\t-\t-\t-\t%s\n' \
    "$(sanitize "$account")" "$(sanitize "$path")" "$(sanitize "$detail")" >>"$report_tmp"
  ((findings += 1))
}

printf '# SSH authorized-key inventory\n' >"$report_tmp"
printf '# generated_utc=%s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" >>"$report_tmp"
printf 'STATUS\tACCOUNT\tFILE\tLINE\tKEY_TYPE\tFINGERPRINT\tDETAIL\n' >>"$report_tmp"

while IFS=: read -r username _ uid _ _ home shell; do
  [[ -n $username && $uid =~ ^[0-9]+$ ]] || continue
  if ((include_system == 0)) && ((uid != 0 && uid < 1000)); then
    continue
  fi
  case $shell in
    */nologin|*/false) continue ;;
  esac
  ((accounts += 1))

  if [[ ! -d $home ]]; then
    record_finding "$username" "$home" 'home directory is missing or inaccessible'
    continue
  fi

  ssh_dir="$home/.ssh"
  [[ -e $ssh_dir ]] || continue
  if [[ ! -d $ssh_dir ]]; then
    record_finding "$username" "$ssh_dir" '.ssh exists but is not a directory'
    continue
  fi

  dir_mode=$(stat -c '%a' -- "$ssh_dir") || { record_finding "$username" "$ssh_dir" 'cannot stat .ssh directory'; continue; }
  dir_owner=$(stat -c '%U' -- "$ssh_dir")
  if (( (8#$dir_mode & 8#022) != 0 )); then
    record_finding "$username" "$ssh_dir" "directory is group/world writable (mode $dir_mode)"
  fi
  if [[ $dir_owner != "$username" && $dir_owner != root ]]; then
    record_finding "$username" "$ssh_dir" "unexpected directory owner: $dir_owner"
  fi

  for key_file in "$ssh_dir/authorized_keys" "$ssh_dir/authorized_keys2"; do
    [[ -e $key_file ]] || continue
    if [[ ! -f $key_file || ! -r $key_file ]]; then
      record_finding "$username" "$key_file" 'file is not a readable regular file'
      continue
    fi

    file_mode=$(stat -c '%a' -- "$key_file")
    file_owner=$(stat -c '%U' -- "$key_file")
    if (( (8#$file_mode & 8#022) != 0 )); then
      record_finding "$username" "$key_file" "file is group/world writable (mode $file_mode)"
    fi
    if [[ $file_owner != "$username" && $file_owner != root ]]; then
      record_finding "$username" "$key_file" "unexpected file owner: $file_owner"
    fi

    line_number=0
    while IFS= read -r line || [[ -n $line ]]; do
      ((line_number += 1))
      trimmed=${line#"${line%%[![:space:]]*}"}
      [[ -z $trimmed || $trimmed == \#* ]] && continue
      printf '%s\n' "$line" >"$tmpdir/one_key"
      fingerprint_output=$(ssh-keygen -lf "$tmpdir/one_key" -E sha256 2>/dev/null || true)
      if [[ -z $fingerprint_output ]]; then
        record_finding "$username" "$key_file:$line_number" 'unparseable authorized_keys entry'
        continue
      fi
      fingerprint=$(awk '{print $2}' <<<"$fingerprint_output")
      key_type=$(awk '{print $NF}' <<<"$fingerprint_output" | tr -d '()')
      [[ -n $fingerprint && -n $key_type ]] || {
        record_finding "$username" "$key_file:$line_number" 'could not extract key fingerprint or type'
        continue
      }
      ((keys += 1))
      printf 'KEY\t%s\t%s\t%d\t%s\t%s\tmode=%s owner=%s\n' \
        "$(sanitize "$username")" "$(sanitize "$key_file")" "$line_number" \
        "$(sanitize "$key_type")" "$(sanitize "$fingerprint")" "$file_mode" "$(sanitize "$file_owner")" >>"$report_tmp"
    done <"$key_file"
  done
done <"$passwd_file"

printf '# summary accounts=%d keys=%d findings=%d\n' "$accounts" "$keys" "$findings" >>"$report_tmp"

if [[ -n $output ]]; then
  output_dir=$(dirname -- "$output")
  [[ -d $output_dir ]] || die "output directory does not exist: $output_dir"
  [[ ! -e $output ]] || die "refusing to overwrite existing output: $output"
  install -m 600 "$report_tmp" "$output"
  printf 'Saved report: %s\n' "$output"
else
  cat "$report_tmp"
fi

((findings == 0)) || exit 1

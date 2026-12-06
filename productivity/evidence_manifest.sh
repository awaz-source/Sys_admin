#!/usr/bin/env bash
# Create or verify a SHA-256 manifest for an evidence directory.
#
# Usage:
#   evidence_manifest.sh create -d DIR -m MANIFEST [-F]
#   evidence_manifest.sh verify -d DIR -m MANIFEST [-o REPORT]
#
# Exit codes: 0 = success/no findings, 1 = verification findings,
#             2 = invalid input or operational error.

set -o errexit
set -o nounset
set -o pipefail
umask 077

usage() {
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

safe_relative_path() {
  local path=$1
  [[ -n $path && $path != /* && $path != '..' && $path != ../* &&
     $path != */../* && $path != */.. && $path != *$'\t'* &&
     $path != *$'\n'* && $path != *$'\r'* ]]
}

absolute_output_path() {
  local path=$1 parent base
  parent=$(dirname -- "$path")
  base=$(basename -- "$path")
  mkdir -p -- "$parent"
  parent=$(readlink -f -- "$parent") || return 1
  printf '%s/%s\n' "$parent" "$base"
}

mode=${1:-}
[[ $mode == create || $mode == verify ]] || { usage >&2; exit 2; }
shift

directory=''
manifest=''
report=''
force=0
while (($#)); do
  case $1 in
    -d|--directory) (($# >= 2)) || die "$1 requires a value"; directory=$2; shift 2 ;;
    -m|--manifest)  (($# >= 2)) || die "$1 requires a value"; manifest=$2; shift 2 ;;
    -o|--output)    (($# >= 2)) || die "$1 requires a value"; report=$2; shift 2 ;;
    -F|--force)     force=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n $directory && -n $manifest ]] || die "both --directory and --manifest are required"
[[ -d $directory ]] || die "evidence directory does not exist: $directory"
[[ $mode == verify || -z $report ]] || die "--output is only valid with verify"
[[ $mode == create || $force -eq 0 ]] || die "--force is only valid with create"

for command_name in find sort sha256sum stat date readlink mktemp; do
  require_command "$command_name"
done

directory_abs=$(readlink -f -- "$directory") || die "cannot resolve evidence directory"
manifest_abs=$(absolute_output_path "$manifest") || die "cannot resolve manifest path"
report_abs=''
if [[ -n $report ]]; then
  report_abs=$(absolute_output_path "$report") || die "cannot resolve report path"
fi

tmpdir=$(mktemp -d)
trap 'rm -rf -- "$tmpdir"' EXIT

collect_files() {
  local output=$1 file rel resolved
  : >"$output"
  while IFS= read -r -d '' file; do
    resolved=$(readlink -f -- "$file") || die "cannot resolve file: $file"
    [[ $resolved == "$manifest_abs" || (-n $report_abs && $resolved == "$report_abs") ]] && continue
    rel=${resolved#"$directory_abs"/}
    [[ $rel != "$resolved" ]] || die "file escaped evidence directory: $file"
    safe_relative_path "$rel" || die "unsupported filename (tab, newline, carriage return, or traversal): $rel"
    printf '%s\0' "$rel" >>"$output"
  done < <(find "$directory_abs" -type f -print0)
  sort -z -o "$output" "$output"
}

if [[ $mode == create ]]; then
  [[ ! -e $manifest_abs || $force -eq 1 ]] || die "manifest exists; use --force to replace it"
  collect_files "$tmpdir/files"
  {
    printf '# evidence-manifest-v1\n'
    printf '# created_utc=%s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    printf '# root=%s\n' "$directory_abs"
    printf '# sha256<TAB>bytes<TAB>mtime_utc<TAB>relative_path\n'
    while IFS= read -r -d '' rel; do
      file="$directory_abs/$rel"
      digest=$(sha256sum -- "$file" | awk '{print $1}')
      bytes=$(stat -c '%s' -- "$file")
      epoch=$(stat -c '%Y' -- "$file")
      mtime=$(date -u -d "@$epoch" +'%Y-%m-%dT%H:%M:%SZ')
      printf '%s\t%s\t%s\t%s\n' "$digest" "$bytes" "$mtime" "$rel"
    done <"$tmpdir/files"
  } >"$tmpdir/manifest"
  install -m 600 "$tmpdir/manifest" "$manifest_abs"
  printf 'Created manifest: %s\n' "$manifest_abs"
  exit 0
fi

[[ -f $manifest_abs ]] || die "manifest does not exist: $manifest_abs"
declare -A listed=()
findings=0
checked=0
{
  printf 'Evidence verification report\n'
  printf 'Generated (UTC): %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
  printf 'Directory: %s\nManifest: %s\n\n' "$directory_abs" "$manifest_abs"
  printf 'STATUS\tPATH\tDETAIL\n'
  while IFS=$'\t' read -r expected_hash expected_bytes expected_mtime rel extra; do
    [[ $expected_hash == \#* || -z $expected_hash ]] && continue
    [[ -z ${extra:-} ]] || die "invalid manifest record with extra fields"
    [[ $expected_hash =~ ^[0-9a-f]{64}$ && $expected_bytes =~ ^[0-9]+$ ]] || die "invalid manifest record"
    safe_relative_path "$rel" || die "unsafe path in manifest: $rel"
    [[ -z ${listed[$rel]+x} ]] || die "duplicate manifest path: $rel"
    listed["$rel"]=1
    ((checked += 1))
    file="$directory_abs/$rel"
    if [[ ! -f $file ]]; then
      printf 'MISSING\t%s\tnot found\n' "$rel"
      ((findings += 1))
      continue
    fi
    actual_hash=$(sha256sum -- "$file" | awk '{print $1}')
    actual_bytes=$(stat -c '%s' -- "$file")
    epoch=$(stat -c '%Y' -- "$file")
    actual_mtime=$(date -u -d "@$epoch" +'%Y-%m-%dT%H:%M:%SZ')
    status='OK'; detail='matches manifest'
    if [[ $actual_hash != "$expected_hash" ]]; then
      status='HASH_MISMATCH'; detail="expected $expected_hash; got $actual_hash"
    elif [[ $actual_bytes != "$expected_bytes" ]]; then
      status='SIZE_MISMATCH'; detail="expected $expected_bytes; got $actual_bytes"
    elif [[ $actual_mtime != "$expected_mtime" ]]; then
      status='MTIME_MISMATCH'; detail="expected $expected_mtime; got $actual_mtime"
    fi
    printf '%s\t%s\t%s\n' "$status" "$rel" "$detail"
    [[ $status == OK ]] || ((findings += 1))
  done <"$manifest_abs"

  collect_files "$tmpdir/current"
  while IFS= read -r -d '' rel; do
    if [[ -z ${listed[$rel]+x} ]]; then
      printf 'UNLISTED\t%s\tnot present in manifest\n' "$rel"
      ((findings += 1))
    fi
  done <"$tmpdir/current"
  printf '\nSummary: checked=%d findings=%d\n' "$checked" "$findings"
} >"$tmpdir/report"

if [[ -n $report_abs ]]; then
  install -m 600 "$tmpdir/report" "$report_abs"
  cat "$tmpdir/report"
  printf '\nSaved report: %s\n' "$report_abs"
else
  cat "$tmpdir/report"
fi
((findings == 0)) || exit 1

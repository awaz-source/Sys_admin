#!/usr/bin/env bash
# Build a chronological Markdown incident timeline from tab-delimited events.
#
# Usage:
#   incident_timeline_builder.sh -i EVENTS.tsv -o TIMELINE.md [-F]
#
# Input format (one event per line):
#   TIMESTAMP<TAB>SOURCE<TAB>EVENT<TAB>EVIDENCE
#
# Timestamps may be any format accepted by GNU date, preferably ISO 8601 with
# an explicit timezone. Blank lines and lines beginning with # are ignored.
# The output is written with mode 600. Use -F to replace an existing output.
# Exit codes: 0 success; 2 invalid input or processing failure.

set -uo pipefail
umask 077

usage() {
  sed -n '2,12s/^# \{0,1\}//p' "$0"
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 2
}

input=''
output=''
force=0
while getopts ':i:o:Fh' option; do
  case "$option" in
    i) input=$OPTARG ;;
    o) output=$OPTARG ;;
    F) force=1 ;;
    h) usage; exit 0 ;;
    :) die "-$OPTARG requires an argument" ;;
    \?) die "unknown option: -$OPTARG" ;;
  esac
done
shift $((OPTIND - 1))
(( $# == 0 )) || die 'unexpected positional arguments'
[[ -n $input ]] || die 'an input file is required (-i EVENTS.tsv)'
[[ -n $output ]] || die 'an output file is required (-o TIMELINE.md)'
[[ -f $input && -r $input ]] || die "input is not a readable regular file: $input"
[[ ! -e $output || $force -eq 1 ]] || die "output exists; use -F to replace it: $output"
output_dir=$(dirname -- "$output")
[[ -d $output_dir ]] || die "output directory does not exist: $output_dir"

for command in awk chmod cp date dirname mktemp rm sort; do
  command -v "$command" >/dev/null 2>&1 || die "required command not found: $command"
done

work_dir=$(mktemp -d) || die 'could not create temporary directory'
trap 'rm -rf -- "$work_dir"' EXIT
rows_file=$work_dir/rows
sorted_file=$work_dir/sorted
summary_file=$work_dir/summary
timeline_file=$work_dir/timeline
: >"$rows_file"

markdown_escape() {
  local value=$1
  value=${value//\\/\\\\}
  value=${value//|/\\|}
  value=${value//$'\r'/ }
  value=${value//$'\n'/ }
  printf '%s' "$value"
}

line_number=0
event_count=0
while IFS= read -r line || [[ -n $line ]]; do
  ((line_number += 1))
  [[ $line =~ ^[[:space:]]*$ || $line =~ ^[[:space:]]*# ]] && continue

  IFS=$'\t' read -r timestamp source event evidence extra <<<"$line"
  [[ -n ${timestamp:-} && -n ${source:-} && -n ${event:-} && -n ${evidence:-} && -z ${extra:-} ]] || \
    die "invalid row $line_number: expected exactly four non-empty tab-delimited fields"
  epoch=$(date -d "$timestamp" +%s 2>/dev/null) || die "invalid timestamp on row $line_number: $timestamp"
  normalized=$(date -u -d "@$epoch" '+%Y-%m-%dT%H:%M:%SZ') || die "could not normalize row $line_number"

  ((event_count += 1))
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$epoch" "$line_number" "$normalized" \
    "$(markdown_escape "$source")" "$(markdown_escape "$event")" \
    "$(markdown_escape "$evidence")" >>"$rows_file"
done <"$input"

(( event_count > 0 )) || die 'input contains no events'
sort -t $'\t' -k1,1n -k2,2n "$rows_file" >"$sorted_file" || die 'could not sort events'
awk -F '\t' '{ count[$4]++ } END { for (source in count) print source "\t" count[source] }' \
  "$sorted_file" | sort -t $'\t' -k1,1 >"$summary_file" || die 'could not summarize sources'

{
  printf '# Incident Timeline\n\n'
  printf -- '- **Generated (UTC):** %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf -- '- **Input:** `%s`\n' "$(markdown_escape "$input")"
  printf -- '- **Events:** %d\n\n' "$event_count"
  printf '## Chronology\n\n'
  printf '| Timestamp (UTC) | Source | Event | Evidence |\n'
  printf '|---|---|---|---|\n'
  while IFS=$'\t' read -r epoch original_line timestamp source event evidence; do
    printf '| %s | %s | %s | %s |\n' "$timestamp" "$source" "$event" "$evidence"
  done <"$sorted_file"
  printf '\n## Events by Source\n\n'
  printf '| Source | Count |\n|---|---:|\n'
  while IFS=$'\t' read -r source count; do
    printf '| %s | %s |\n' "$source" "$count"
  done <"$summary_file"
  printf '\n## Analyst Notes\n\n- _Add conclusions, gaps, and follow-up actions here._\n'
} >"$timeline_file"

cp -- "$timeline_file" "$output" || die "could not write output: $output"
chmod 600 -- "$output" || die "could not secure output permissions: $output"
printf 'Timeline saved to %s\n' "$output"

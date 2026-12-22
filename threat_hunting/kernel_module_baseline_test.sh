#!/usr/bin/env bash

# Kernel Module Baseline Test
#
# Purpose:
#   Compare currently loaded Linux kernel modules with an approved baseline.
#   An unexpected module may be legitimate, but it should be reviewed because
#   kernel modules run with powerful privileges.
#
# Usage:
#   ./kernel_module_baseline_test.sh BASELINE_FILE [MODULES_FILE]
#
# Normally MODULES_FILE is omitted and /proc/modules is checked. The optional
# argument makes it possible to practice safely with a controlled text file.
#
# Safe lab example:
#   printf 'loop\nnf_conntrack\n' > /tmp/approved-modules.txt
#   printf 'loop 1 0 - Live 0x0\nnf_conntrack 1 0 - Live 0x0\n' \
#       > /tmp/current-modules.txt
#   ./kernel_module_baseline_test.sh \
#       /tmp/approved-modules.txt /tmp/current-modules.txt
#
# Add `unexpected_lab 1 0 - Live 0x0` to the current file to create a finding.
# This script is read-only and does not load or unload any kernel modules.

show_usage() {
    echo "Usage: $0 BASELINE_FILE [MODULES_FILE]"
    echo "Example: $0 approved-modules.txt /proc/modules"
}

pass() {
    echo "[PASS] No unexpected loaded kernel modules were found."
}

fail() {
    echo "[FAIL] Unexpected loaded kernel modules require review."
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
    show_usage
    exit 2
fi

BASELINE_FILE="$1"
MODULES_FILE="${2:-/proc/modules}"

# Both inputs must be readable regular files. An empty /proc/modules file is
# possible when a kernel has no loadable modules, so only the baseline must be
# nonempty to prevent a meaningless test.
if [[ ! -f "$BASELINE_FILE" || ! -r "$BASELINE_FILE" ]]; then
    echo "Error: cannot read baseline file: $BASELINE_FILE"
    exit 2
fi

if [[ ! -s "$BASELINE_FILE" ]]; then
    echo "Error: baseline file is empty."
    exit 2
fi

if [[ ! -f "$MODULES_FILE" || ! -r "$MODULES_FILE" ]]; then
    echo "Error: cannot read modules file: $MODULES_FILE"
    exit 2
fi

for COMMAND in awk sort comm mktemp; do
    if ! command -v "$COMMAND" >/dev/null 2>&1; then
        echo "Error: required command was not found: $COMMAND"
        exit 2
    fi
done

# Temporary files hold normalized, sorted lists. `comm` requires both inputs to
# be sorted before it can compare them correctly.
APPROVED_LIST=$(mktemp)
CURRENT_LIST=$(mktemp)
UNEXPECTED_LIST=$(mktemp)

cleanup() {
    rm -f "$APPROVED_LIST" "$CURRENT_LIST" "$UNEXPECTED_LIST"
}
trap cleanup EXIT

# The baseline contains one approved module name per line. Blank lines and
# comments beginning with # are ignored so the file can include study notes.
awk 'NF > 0 && $1 !~ /^#/ { print $1 }' "$BASELINE_FILE" | \
    sort -u > "$APPROVED_LIST"

# In /proc/modules, the first field is the module name. The remaining fields
# describe size, dependencies, state, and memory address and are not compared.
awk 'NF > 0 { print $1 }' "$MODULES_FILE" | sort -u > "$CURRENT_LIST"

# `comm -13` hides approved-only and shared lines, leaving modules that appear
# only in the current list.
comm -13 "$APPROVED_LIST" "$CURRENT_LIST" > "$UNEXPECTED_LIST"
RESULT=$?

if [[ $RESULT -ne 0 ]]; then
    echo "Error: module comparison could not be completed."
    exit 2
fi

echo "Kernel module baseline test"
echo "Baseline: $BASELINE_FILE"
echo "Source:   $MODULES_FILE"
echo

if [[ ! -s "$UNEXPECTED_LIST" ]]; then
    pass
    exit 0
fi

fail
echo "Unexpected module names:"
cat "$UNEXPECTED_LIST"
echo
echo "Confirm package, driver, and change records before taking action."
echo "Limitation: a trusted baseline can still omit a required new driver."
exit 1

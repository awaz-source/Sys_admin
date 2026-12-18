#!/usr/bin/env bash

# World-Writable File Test
#
# Purpose:
#   Find regular files that any local user can modify. Unexpected world-
#   writable files may let another account alter scripts, configuration, or
#   application data. This is a defensive test, not an exploitation script.
#
# Usage:
#   ./world_writable_file_test.sh DIRECTORY
#
# Safe lab example:
#   mkdir -p /tmp/permission-lab
#   touch /tmp/permission-lab/secure.txt /tmp/permission-lab/open.txt
#   chmod 640 /tmp/permission-lab/secure.txt
#   chmod 666 /tmp/permission-lab/open.txt
#   ./world_writable_file_test.sh /tmp/permission-lab
#
# Expected result:
#   open.txt is reported and the script exits with status 1. After changing it
#   to mode 640, the test should pass and exit with status 0.
#
# Only examine systems and directories you own or are authorized to test.
# A world-writable file is a finding to review, not automatic proof of abuse.

# We do not use `set -e` because `find` failures need a clear error message.

show_usage() {
    echo "Usage: $0 DIRECTORY"
    echo "Example: $0 /tmp/permission-lab"
}

pass() {
    echo "[PASS] No world-writable regular files were found."
}

fail() {
    echo "[FAIL] World-writable regular files were found."
}

if [[ $# -ne 1 ]]; then
    show_usage
    exit 2
fi

TARGET_DIR="$1"

# -d confirms that the supplied path is a directory. -r confirms that the
# current user can at least begin reading it.
if [[ ! -d "$TARGET_DIR" || ! -r "$TARGET_DIR" ]]; then
    echo "Error: directory is missing or unreadable: $TARGET_DIR"
    exit 2
fi

if ! command -v find >/dev/null 2>&1; then
    echo "Error: the find command is required."
    exit 2
fi

# Temporary files keep normal findings separate from permission errors.
# mktemp chooses unpredictable names, which is safer than a fixed /tmp name.
REPORT_FILE=$(mktemp)
ERROR_FILE=$(mktemp)

# The trap removes both temporary files whenever the script exits.
cleanup() {
    rm -f "$REPORT_FILE" "$ERROR_FILE"
}
trap cleanup EXIT

echo "Checking directory: $TARGET_DIR"
echo

# find options used here:
#   -xdev       stay on the same filesystem as the starting directory
#   -type f     examine regular files only
#   -perm -0002 match files where the 'other write' bit is enabled
#   -print      write each matching path to the report
#
# This command does not change permissions or open the file contents.
find "$TARGET_DIR" -xdev -type f -perm -0002 -print \
    >"$REPORT_FILE" 2>"$ERROR_FILE"
RESULT=$?

# An inaccessible subdirectory can make a scan incomplete. Treat that as a
# setup error instead of giving a misleading PASS result.
if [[ $RESULT -ne 0 ]]; then
    echo "[ERROR] The directory scan was incomplete:"
    cat "$ERROR_FILE"
    exit 2
fi

# -s is true when the report contains at least one byte, which means find
# printed at least one matching file.
if [[ -s "$REPORT_FILE" ]]; then
    fail
    echo "Review these files:"
    cat "$REPORT_FILE"
    echo
    echo "Confirm each finding before changing permissions."
    exit 1
fi

pass
exit 0

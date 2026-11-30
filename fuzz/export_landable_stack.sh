#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Meta/Sapling-style "[noland]" stack projection helper:
# Rebuilds a pure upstream-ready branch (default: bugfix/audit-stack) from an
# interleaved narrative stack (default: fuzz/mechanical) by cherry-picking
# every commit on base..source whose subject does NOT begin with "[noland]".
set -euo pipefail

BASE_REF="${1:-master}"
SOURCE_BRANCH="${2:-fuzz/mechanical}"
TARGET_BRANCH="${3:-bugfix/audit-stack}"

TMP_BRANCH="__tmp_landable_projection_$$"
orig_branch="$(git symbolic-ref --short HEAD)"

cleanup() {
    git checkout -q "${orig_branch}" 2>/dev/null || true
    git branch -D "${TMP_BRANCH}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

git checkout -q -b "${TMP_BRANCH}" "${BASE_REF}"

count=0
skipped=0
for sha in $(git rev-list --reverse "${BASE_REF}..${SOURCE_BRANCH}"); do
    subj="$(git log -1 --format=%s "${sha}")"
    if [[ "${subj}" == \[noland\]* ]]; then
        skipped=$((skipped + 1))
        continue
    fi
    git cherry-pick "${sha}" >/dev/null
    count=$((count + 1))
done

# Verify non-fuzz source trees are byte-for-byte identical!
diff_stat="$(git diff "${TMP_BRANCH}" "${SOURCE_BRANCH}" -- src/ libnvme/ test/ scripts/ ccan/ meson.build)"
if [ -n "${diff_stat}" ]; then
    echo "[!] ERROR: non-[noland] projection diverged from ${SOURCE_BRANCH}!" >&2
    exit 1
fi

git branch -f "${TARGET_BRANCH}" "${TMP_BRANCH}"
echo "[+] Projected ${count} landable commits (skipped ${skipped} [noland] commits) -> ${TARGET_BRANCH}"

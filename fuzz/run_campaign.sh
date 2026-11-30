#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Parallel mechanical fuzzing runner for libnvme & libnvme-mi
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTDIR="${OUTDIR:-${ROOT}/fuzz/out}"
DURATION="${1:-20}"
if [ -z "${WORKERS:-}" ]; then
    ncpus="$(nproc 2>/dev/null || echo 4)"
    WORKERS=$(( ncpus / 6 ))
    [ "${WORKERS}" -lt 1 ] && WORKERS=1
fi
CORPUS_ROOT="${CORPUS_ROOT:-/tmp/libnvme-fuzz-corpora}"
LOG_ROOT="${LOG_ROOT:-/tmp/libnvme-fuzz-logs}"

# On modern aarch64 kernels (Linux 6.6+) with high vm.mmap_rnd_bits, disabling
# ASLR via setarch avoids ASan shadow-mapping collisions when permitted.
RUN_PREFIX=()
if command -v setarch >/dev/null 2>&1 && setarch "$(uname -m)" -R true 2>/dev/null; then
    RUN_PREFIX=(setarch "$(uname -m)" -R)
fi

mkdir -p "${CORPUS_ROOT}" "${LOG_ROOT}"
echo "leak:fuzzer::FuzzWithFork" > "${LOG_ROOT}/lsan.supp"

export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1:allocator_may_return_null=1:max_allocation_size_mb=64:quarantine_size_mb=16"
export LSAN_OPTIONS="suppressions=${LOG_ROOT}/lsan.supp"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

TARGETS=(
    fuzz_diff_ioctl_mi
    fuzz_nbft
    fuzz_l2_custom_mutator_nbft
    fuzz_mi_mctp
    fuzz_l2_dbus_mctp
    fuzz_ioctl_mock
    fuzz_ioctl_all_cmds
    fuzz_l2_uring_dmi_keys
    fuzz_l2_cov_gap
    fuzz_l2_whitefox
    fuzz_uri_tls_json
    fuzz_tree_sysfs
)

for t in "${TARGETS[@]}"; do
    mkdir -p "${CORPUS_ROOT}/${t}"
done
cp -f "${OUTDIR}"/corpus_nbft/* "${CORPUS_ROOT}/fuzz_nbft/" 2>/dev/null || true
cp -f "${OUTDIR}"/corpus_uri_tls_json/* "${CORPUS_ROOT}/fuzz_uri_tls_json/" 2>/dev/null || true

echo "[+] Launching ${#TARGETS[@]} mechanical fuzzers (${WORKERS} workers each, ${DURATION}s)..."
pids=()
names=()
for t in "${TARGETS[@]}"; do
    workdir="${LOG_ROOT}/${t}"
    rm -rf "${workdir}"
    mkdir -p "${workdir}"
    (
        cd "${workdir}"
        "${RUN_PREFIX[@]}" "${OUTDIR}/${t}" "${CORPUS_ROOT}/${t}" \
            -fork="${WORKERS}" \
            -timeout=5 \
            -ignore_ooms=0 \
            -ignore_timeouts=0 \
            -ignore_crashes=0 \
            -rss_limit_mb=2048 \
            -max_total_time="${DURATION}" \
            -print_final_stats=1 \
            > "${workdir}/run.log" 2>&1
    ) &
    pids+=("$!")
    names+=("${t}")
done

failed=0
for idx in "${!pids[@]}"; do
    t="${names[$idx]}"
    pid="${pids[$idx]}"
    if wait "${pid}"; then
        last_fork_line=$(grep -E "^#[0-9]+: cov:" "${LOG_ROOT}/${t}/run.log" | tail -n1 || true)
        if [ -n "${last_fork_line}" ]; then
            execs=$(echo "${last_fork_line}" | sed -E 's/^#([0-9]+):.*/\1/')
            cov=$(echo "${last_fork_line}" | sed -E 's/.*cov: ([0-9]+).*/\1/')
            rate=$(echo "${last_fork_line}" | sed -E 's/.*exec\/s: ([0-9]+).*/\1/')
        else
            execs=$(grep -E "stat::number_of_executed_units:" "${LOG_ROOT}/${t}/run.log" | tail -n1 | awk '{print $2}' || true)
            cov="?"
            rate=$(grep -E "stat::average_exec_per_sec:" "${LOG_ROOT}/${t}/run.log" | tail -n1 | awk '{print $2}' || true)
        fi
        corp=$(ls -1 "${CORPUS_ROOT}/${t}" 2>/dev/null | wc -l)
        printf "  [PASS] %-20s execs=%-12s cov=%-6s exec/s=%-8s corpus=%s\n" \
            "${t}" "${execs:-?}" "${cov:-?}" "${rate:-?}" "${corp}"
    else
        echo "  [FAIL] ${t}! Tail of ${LOG_ROOT}/${t}/run.log:"
        tail -n 40 "${LOG_ROOT}/${t}/run.log"
        failed=1
    fi
done

exit "${failed}"

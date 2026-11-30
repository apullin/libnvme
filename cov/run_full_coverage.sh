#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Unified source-based code coverage harness (meson unit tests + all fuzzer
# corpora + deterministic cov/ sweep binaries).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COV_BUILD="${COV_BUILD:-/tmp/libnvme-cov100-build}"
COV_OUT="${COV_OUT:-/tmp/libnvme-cov100-bins}"
PROF_DIR="${PROF_DIR:-/tmp/libnvme-cov100-profraw}"
CORPUS_ROOT="${CORPUS_ROOT:-/tmp/libnvme-fuzz-corpora}"

rm -rf "${COV_OUT}" "${PROF_DIR}"
mkdir -p "${COV_OUT}" "${PROF_DIR}"

COV_FLAGS="-O1 -g -fprofile-instr-generate -fcoverage-mapping"
if [ ! -f "${COV_BUILD}/build.ninja" ]; then
    CC="${CC:-clang}" CXX="${CXX:-clang++}" \
    CFLAGS="${COV_FLAGS}" CXXFLAGS="${COV_FLAGS}" LDFLAGS="${COV_FLAGS}" \
        meson setup "${COV_BUILD}" "${ROOT}" \
        -Ddefault_library=both -Db_lundef=false -Ddocs=false -Dpython=disabled \
        -Dexamples=false -Dtests=true \
        -Djson-c=enabled -Dopenssl=enabled -Dkeyutils=enabled \
        -Dlibdbus=enabled -Dliburing=enabled >/dev/null
fi
meson compile -C "${COV_BUILD}" -j 16 >/dev/null

# 1. Run full upstream unit test suite under LLVM_PROFILE_FILE
LLVM_PROFILE_FILE="${PROF_DIR}/ut-%p-%m.profraw" \
    meson test -C "${COV_BUILD}" >/dev/null || true

cp "${COV_BUILD}/src/libnvme-mi.a" "${COV_BUILD}/libnvme-mi-nolog.a"
llvm-ar d "${COV_BUILD}/libnvme-mi-nolog.a" nvme_log.c.o

cfg="$(find "${COV_BUILD}" -name config.h | head -n 1)"
COMMON="-std=gnu99 -D_GNU_SOURCE -Wno-deprecated-declarations ${COV_FLAGS} -include ${cfg} -I${ROOT} -I$(dirname "${cfg}") -I${ROOT}/src -I${ROOT}/ccan $(pkg-config --cflags json-c dbus-1 liburing)"
DEPS="$(pkg-config --libs json-c openssl libkeyutils dbus-1 liburing) -lpthread -ldl"

objs=(
    "-object" "${COV_BUILD}/src/libnvme.so.1.16.2"
    "-object" "${COV_BUILD}/src/libnvme-mi.so.1.16.2"
)
for ut in "${COV_BUILD}"/test/test-* "${COV_BUILD}"/test/tree "${COV_BUILD}"/test/ioctl/test-*; do
    [ -f "${ut}" ] && [ -x "${ut}" ] || continue
    case "${ut}" in *.so*|*.p|*/test-mi|*/test-cpp|*/test-misc|*/test-register|*/test-zns|*/main-test) continue ;; esac
    objs+=("-object" "${ut}")
done

# 2. Replay all 12 fuzzer corpora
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

first=""
for t in "${TARGETS[@]}"; do
    extra=""
    if [ "${t}" = "fuzz_nbft" ] || [ "${t}" = "fuzz_l2_custom_mutator_nbft" ]; then
        extra="-Wl,--allow-multiple-definition"
        libs="${COV_BUILD}/src/libnvme.a ${COV_BUILD}/ccan/libccan.a ${DEPS}"
    elif [ "${t}" = "fuzz_mi_mctp" ] || [ "${t}" = "fuzz_l2_dbus_mctp" ]; then
        libs="${COV_BUILD}/src/libnvme-mi.a ${COV_BUILD}/ccan/libccan.a ${DEPS}"
    elif [ "${t}" = "fuzz_l2_whitefox" ]; then
        extra="-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup,--wrap=strndup,--wrap=asprintf"
        libs="${COV_BUILD}/libnvme-mi-nolog.a ${COV_BUILD}/src/libnvme.a ${COV_BUILD}/ccan/libccan.a ${DEPS}"
    else
        libs="${COV_BUILD}/libnvme-mi-nolog.a ${COV_BUILD}/src/libnvme.a ${COV_BUILD}/ccan/libccan.a ${DEPS}"
    fi
    "${CC:-clang}" ${COMMON} ${extra} "${ROOT}/fuzz/${t}.c" "${ROOT}/fuzz/standalone_main.c" ${libs} -o "${COV_OUT}/${t}"
    if [ -z "${first}" ]; then first="${COV_OUT}/${t}"; else objs+=("-object" "${COV_OUT}/${t}"); fi
    mkdir -p "${CORPUS_ROOT}/${t}"
    LLVM_PROFILE_FILE="${PROF_DIR}/fuzz-${t}-%p.profraw" "${COV_OUT}/${t}" "${CORPUS_ROOT}/${t}" >/dev/null 2>&1
done

# 3. Compile & run any deterministic coverage-sweep binaries in cov/cov_*.c
shopt -s nullglob
for src in "${ROOT}"/cov/cov_*.c; do
    name="$(basename "${src}" .c)"
    wrap_flags="$(grep -oE '// WRAP: .*' "${src}" | sed 's|// WRAP: ||' || true)"
    "${CC:-clang}" ${COMMON} ${wrap_flags} "${src}" \
        "${COV_BUILD}/libnvme-mi-nolog.a" "${COV_BUILD}/src/libnvme.a" "${COV_BUILD}/ccan/libccan.a" \
        ${DEPS} -o "${COV_OUT}/${name}"
    objs+=("-object" "${COV_OUT}/${name}")
    (cd "${ROOT}" && LLVM_PROFILE_FILE="${PROF_DIR}/sweep-${name}-%p.profraw" "${COV_OUT}/${name}" >/dev/null 2>&1)
done

llvm-profdata merge -sparse "${PROF_DIR}"/*.profraw -o "${PROF_DIR}/merged.profdata"
llvm-cov report "${first}" "${objs[@]}" -instr-profile="${PROF_DIR}/merged.profdata" \
    "${ROOT}/src/nvme"

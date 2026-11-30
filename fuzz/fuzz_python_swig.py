#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""
Randomized stateful property & GC-stress fuzzer for SWIG Python bindings
(libnvme/nvme.i). Designed to run with AddressSanitizer + UBSan preloaded into
python3 to catch NULL typemap dereferences, OOB list writes, and GC UAFs.
"""

import gc
import os
import random
import shutil
import sys
import tempfile
import time

from libnvme import nvme


def mutate_bytes(seed_bytes: bytes, rng: random.Random) -> bytes:
    buf = bytearray(seed_bytes)
    if not buf:
        buf = bytearray(rng.randbytes(64))
    n_mut = rng.randint(1, 8)
    for _ in range(n_mut):
        kind = rng.randint(0, 3)
        idx = rng.randrange(len(buf))
        if kind == 0:
            buf[idx] ^= 1 << rng.randint(0, 7)
        elif kind == 1:
            buf[idx] = rng.randint(0, 255)
        elif kind == 2 and len(buf) > 4:
            del buf[idx : min(len(buf), idx + rng.randint(1, 8))]
        else:
            buf[idx:idx] = rng.randbytes(rng.randint(1, 8))
    # 50% of the time repair the 8-bit ACPI NBFT checksum at byte 9
    if len(buf) >= 48 and rng.randint(0, 1) == 1:
        buf[0:4] = b"NBFT"
        ln = len(buf)
        buf[4:8] = ln.to_bytes(4, "little")
        buf[8] = 1
        buf[9] = 0
        s = sum(buf) & 0xFF
        buf[9] = (-s) & 0xFF
    return bytes(buf)


def fuzz_nbft_python(nbft_dir: str, rng: random.Random, tmp_file: str) -> None:
    seeds = []
    if os.path.isdir(nbft_dir):
        for fn in os.listdir(nbft_dir):
            p = os.path.join(nbft_dir, fn)
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    seeds.append(f.read())
    for seed in seeds:
        try:
            d = nvme.nbft_get(tmp_file if False else os.path.join(nbft_dir, os.listdir(nbft_dir)[0]))
            _ = repr(d)
        except Exception:
            pass
        break

    for _ in range(300):
        base = rng.choice(seeds) if seeds else b""
        mut = mutate_bytes(base, rng)
        with open(tmp_file, "wb") as f:
            f.write(mut)
        try:
            res = nvme.nbft_get(tmp_file)
            if res is not None:
                _ = repr(res)
        except Exception:
            pass


def fuzz_topology_and_gc(rng: random.Random, duration_sec: float) -> int:
    end = time.monotonic() + duration_sec
    iters = 0
    transports = ["tcp", "rdma", "fc", "loop"]
    addrs = [None, "", "127.0.0.1", "::1", "fe80::1%lo"]
    ports = [None, "", "4420", "8009"]
    nqns = [
        None,
        "",
        "nqn.2014-08.org.nvmexpress.discovery",
        "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555",
    ]

    os.makedirs(os.path.join(os.environ["LIBNVME_SYSFS_PATH"], "sys/class/nvme-subsystem/nvme-subsys0"), exist_ok=True)
    c0 = os.path.join(os.environ["LIBNVME_SYSFS_PATH"], "sys/class/nvme/nvme0")
    ns0 = os.path.join(c0, "nvme0n1")
    os.makedirs(os.path.join(ns0, "queue"), exist_ok=True)
    for k, v in [("subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555"),
                 ("model", "FuzzModel"), ("serial", "SN0"), ("firmware_rev", "1.0")]:
        with open(os.path.join(os.environ["LIBNVME_SYSFS_PATH"], "sys/class/nvme-subsystem/nvme-subsys0", k), "w") as f:
            f.write(v + "\n")
    for k, v in [("transport", "tcp"), ("state", "live"), ("address", "traddr=127.0.0.1,trsvcid=4420"),
                 ("subsysnqn", "nqn.2014-08.org.nvmexpress:uuid:11111111-2222-3333-4444-555555555555")]:
        with open(os.path.join(c0, k), "w") as f:
            f.write(v + "\n")
    sub_link = os.path.join(os.environ["LIBNVME_SYSFS_PATH"], "sys/class/nvme-subsystem/nvme-subsys0/nvme0")
    if not os.path.lexists(sub_link):
        os.symlink(c0, sub_link)
    for k, v in [("nsid", "1"), ("size", "4096"), ("queue/logical_block_size", "512"),
                 ("eui", "0011223344556677"), ("nguid", "00112233445566778899aabbccddeeff"),
                 ("wwid", "uuid.11111111-2222-3333-4444-555555555555"), ("csi", "0"), ("nuse", "64"), ("metadata_bytes", "0")]:
        with open(os.path.join(ns0, k), "w") as f:
            f.write(v + "\n")

    while time.monotonic() < end:
        iters += 1
        r = nvme.root()
        r.log_level("err")
        r.refresh_topology()
        live_refs = []

        for _ in range(rng.randint(1, 10)):
            op = rng.randint(0, 7)
            try:
                if op == 0:
                    h = nvme.host(
                        r,
                        hostnqn=rng.choice(nqns),
                        hostid=rng.choice([None, "11111111-2222-3333-4444-555555555555"]),
                        hostsymname=rng.choice([None, "", "sym-" + str(rng.randint(0, 99))]),
                    )
                    live_refs.append(h)
                    _ = h.hostnqn, h.hostid, h.hostsymname, h.dhchap_key
                elif op == 1 and live_refs:
                    hs = [x for x in live_refs if isinstance(x, nvme.host)]
                    if hs:
                        h = rng.choice(hs)
                        s = nvme.subsystem(h, subsysnqn=rng.choice(nqns) or "nqn.test")
                        live_refs.append(s)
                        _ = s.name, s.nqn, list(s.controllers()), list(s.namespaces())
                elif op == 2:
                    c = nvme.ctrl(
                        r,
                        subsysnqn=rng.choice(nqns) or "nqn.2014-08.org.nvmexpress.discovery",
                        transport=rng.choice(transports),
                        traddr=rng.choice(addrs),
                        host_traddr=rng.choice(addrs),
                        host_iface=rng.choice([None, "lo"]),
                        trsvcid=rng.choice(ports),
                    )
                    live_refs.append(c)
                    _ = (
                        c.name,
                        c.transport,
                        c.subsysnqn,
                        c.traddr,
                        c.trsvcid,
                        c.address,
                        c.state,
                        c.dhchap_key,
                        c.cntrltype,
                        c.dctype,
                    )
                elif op == 3 and live_refs:
                    rng.shuffle(live_refs)
                    live_refs.pop()
                    gc.collect()
                elif op == 4:
                    for h in r.hosts():
                        live_refs.append(h)
                        for s in h.subsystems():
                            live_refs.append(s)
                            for n in s.namespaces():
                                live_refs.append(n)
                                _ = n.name, n.nsid, n.lba_size, n.lba_count, n.eui, n.nguid, n.uuid
                            for c in s.controllers():
                                live_refs.append(c)
                                _ = c.transport, c.name, c.address
                                for n in c.namespaces():
                                    live_refs.append(n)
                                    _ = n.name, n.nsid
                elif op == 5 and live_refs:
                    cs = [x for x in live_refs if isinstance(x, nvme.ctrl)]
                    hs = [x for x in live_refs if isinstance(x, nvme.host)]
                    if cs and hs:
                        cfg = rng.choice([
                            None,
                            {},
                            {"host_traddr": "127.0.0.1", "host_iface": "lo", "nr_io_queues": 4, "hdr_digest": True},
                            {"host_traddr": b"127.0.0.1", 123: "bad_key", "tos": 0, "duplicate_connect": False},
                        ])
                        if cfg is None:
                            cs[0].connect(hs[0])
                        else:
                            cs[0].connect(hs[0], cfg)
                elif op == 6:
                    _ = nvme.hostnqn_from_file(), nvme.hostid_from_file()
                else:
                    r.refresh_topology()
            except (TypeError, RuntimeError, AttributeError, ValueError, OSError):
                pass

        # Drop root BEFORE live_refs half the time to stress SWIG GC ownership!
        if rng.randint(0, 1) == 0:
            del r
            gc.collect()
            del live_refs
            gc.collect()
        else:
            del live_refs
            gc.collect()
            del r
            gc.collect()

    return iters


def main() -> int:
    duration = float(sys.argv[1]) if len(sys.argv) > 1 else 15.0
    nbft_dir = sys.argv[2] if len(sys.argv) > 2 else "/tmp/libnvme-fuzz-corpora/fuzz_nbft"
    rng = random.Random(0xC0FFEE42)

    tmpd = tempfile.mkdtemp(prefix="py-nvme-fuzz-")
    try:
        sysfs_dir = os.path.join(tmpd, "sysfs")
        os.makedirs(sysfs_dir, exist_ok=True)
        os.environ["LIBNVME_SYSFS_PATH"] = sysfs_dir

        tmp_nbft = os.path.join(tmpd, "fuzz.nbft")
        fuzz_nbft_python(nbft_dir, rng, tmp_nbft)
        iters = fuzz_topology_and_gc(rng, duration)
        print(f"[PASS] fuzz_python_swig: 300 mutated NBFT tables + {iters} topology/GC cycles clean")
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

import argparse
import csv
import datetime as dt
import os
import platform
import random
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

DATASETS = {
    "small":  (100,    10),
    "medium": (500,   100),
    "large":  (1000,  500),
}

FILE_TYPES = [
    (".txt",  0.30, "text"),
    (".csv",  0.20, "csv"),
    (".json", 0.10, "json"),
    (".log",  0.10, "log"),
    (".bin",  0.30, "binary"),
]
SUBDIRS = ["documents", "finance", "hr/records", "projects/src", "media", "logs"]

SCENARIOS = ["deletion", "modification", "corruption", "addition",
             "ransomware", "total_loss"]
RESTORE_MODES = ["quick", "checksum"]

RSYNC = shlex.split(os.environ.get("BACKUP_LAB_RSYNC", "rsync"))
SHA_CHUNK = 400
ENV = dict(os.environ, LC_ALL="C")

WORDS = ("backup restore integrity hash archive snapshot recovery server client "
         "network storage policy audit record invoice report employee project "
         "budget schedule incident review update version release customer data "
         "system module config account balance transfer quarterly annual").split()


class Logger:
    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8")

    def __call__(self, msg=""):
        line = f"[{dt.datetime.now():%H:%M:%S}] {msg}"
        print(line, flush=True)
        self.f.write(line + "\n")
        self.f.flush()


def run(cmd, cwd=None, check=True):
    p = subprocess.run(cmd, cwd=cwd, env=ENV, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(map(str, cmd))}\n{p.stderr}")
    return p


def first_line(cmd):
    try:
        return run(cmd, check=False).stdout.splitlines()[0].strip()
    except Exception:
        return "n/a"


def safe_rmtree(path, root):
    path, root = Path(path).resolve(), Path(root).resolve()
    if root not in path.parents:
        raise RuntimeError(f"refusing to delete {path}: outside {root}")
    if path.exists():
        shutil.rmtree(path)


def list_files(root):
    root = Path(root)
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def drop_caches(log):
    try:
        os.sync()
        with open("/proc/sys/vm/drop_caches", "w") as f:
            f.write("3\n")
    except Exception as e:
        log(f"  warning: could not drop caches ({e})")


def text_pool(rng, size=1 << 20):
    out, n = [], 0
    while n < size:
        line = " ".join(rng.choice(WORDS) for _ in range(rng.randint(6, 14))) + ".\n"
        out.append(line)
        n += len(line)
    return "".join(out)


def make_content(rng, kind, size, pool):
    if kind == "binary":
        return rng.randbytes(size)
    if kind == "csv":
        head = "id,date,account,amount,status\n"
        rows, n = [head], len(head)
        i = 0
        while n < size:
            r = (f"{i},2026-{rng.randint(1,12):02d}-{rng.randint(1,28):02d},"
                 f"ACC{rng.randint(1000,9999)},{rng.uniform(1,9999):.2f},"
                 f"{rng.choice(['ok','pending','failed'])}\n")
            rows.append(r); n += len(r); i += 1
        return "".join(rows).encode()[:size]
    if kind == "json":
        body, n, i = ["[\n"], 2, 0
        while n < size:
            r = (f'  {{"id": {i}, "user": "user{rng.randint(1,500)}", '
                 f'"action": "{rng.choice(WORDS)}", "value": {rng.randint(0,10**6)}}},\n')
            body.append(r); n += len(r); i += 1
        return "".join(body).encode()[:size]
    if kind == "log":
        lines, n = [], 0
        while n < size:
            r = (f"2026-11-{rng.randint(1,28):02d} {rng.randint(0,23):02d}:{rng.randint(0,59):02d}:"
                 f"{rng.randint(0,59):02d} {rng.choice(['INFO','WARN','ERROR'])} "
                 f"{rng.choice(WORDS)} {rng.choice(WORDS)} id={rng.randint(1,10**6)}\n")
            lines.append(r); n += len(r)
        return "".join(lines).encode()[:size]
    start = rng.randrange(0, len(pool) - 1)
    body = (pool[start:] + pool) * (size // len(pool) + 1)
    return (f"Document {rng.getrandbits(64):016x}\n" + body).encode()[:size]


def file_sizes(rng, count, total_bytes):
    raw = [rng.lognormvariate(0, 1.2) for _ in range(count)]
    scale = total_bytes / sum(raw)
    return [max(64, int(r * scale)) for r in raw]


def generate_dataset(dest, files, total_mb, seed, log):
    rng = random.Random(seed)
    pool = text_pool(rng)
    dest.mkdir(parents=True)
    kinds = []
    for ext, share, kind in FILE_TYPES:
        kinds += [(ext, kind)] * round(files * share)
    kinds = (kinds + [(".txt", "text")] * files)[:files]
    rng.shuffle(kinds)
    total = 0
    for i, ((ext, kind), size) in enumerate(zip(kinds, file_sizes(rng, files, total_mb << 20))):
        sub = dest / rng.choice(SUBDIRS)
        sub.mkdir(parents=True, exist_ok=True)
        data = make_content(rng, kind, size, pool)
        (sub / f"file_{i:05d}{ext}").write_bytes(data)
        total += len(data)
    log(f"  generated {files} files, {total / 2**20:.1f} MiB")
    return total


def sha256_tree(root):
    files, hashes = list_files(root), {}
    for i in range(0, len(files), SHA_CHUNK):
        out = run(["sha256sum", "--"] + files[i:i + SHA_CHUNK], cwd=root).stdout
        for line in out.splitlines():
            h, name = line.split(None, 1)
            hashes[name.lstrip("*").strip()] = h
    return hashes


def write_manifest(hashes, path):
    with open(path, "w", encoding="utf-8") as f:
        for name in sorted(hashes):
            f.write(f"{hashes[name]}  {name}\n")


def verify(expected, root):
    actual = sha256_tree(root)
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    mismatched = sorted(n for n in expected if n in actual and actual[n] != expected[n])
    matched = len(expected) - len(missing) - len(mismatched)
    return {"matched": matched, "missing": len(missing), "mismatched": len(mismatched),
            "extra": len(extra), "bad_files": (missing + mismatched + extra)[:10]}


def stat_num(text, label):
    m = re.search(rf"^{re.escape(label)}:\s*([\d,\.]+)", text, re.M)
    return int(re.sub(r"[^\d]", "", m.group(1))) if m else 0


def rsync(src, dst, extra=()):
    Path(dst).mkdir(parents=True, exist_ok=True)
    cmd = RSYNC + ["-a", "--delete", "--stats", *extra, f"{src}/", f"{dst}/"]
    t0 = time.perf_counter()
    p = run(cmd)
    secs = time.perf_counter() - t0
    return {"seconds": round(secs, 4), "rc": p.returncode,
            "files_transferred": stat_num(p.stdout, "Number of regular files transferred"),
            "bytes_transferred": stat_num(p.stdout, "Total transferred file size"),
            "bytes_sent": stat_num(p.stdout, "Total bytes sent"),
            "cmd": " ".join(cmd)}


def unique_bytes(*dirs):
    seen, total, per_dir = set(), 0, []
    for d in dirs:
        n = 0
        for p in Path(d).rglob("*"):
            if p.is_file():
                st = p.stat()
                key = (st.st_dev, st.st_ino)
                if key not in seen:
                    seen.add(key); n += st.st_size
        per_dir.append(n); total += n
    return per_dir


def churn(src, fraction, rng):
    files = list_files(src)
    k = max(1, int(len(files) * fraction))
    for name in rng.sample(files, k):
        with open(src / name, "ab") as f:
            f.write(f"\nedit {rng.getrandbits(32):08x}\n".encode())
    new = max(1, k // 2)
    for i in range(new):
        p = src / "documents" / f"new_{i:04d}.txt"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(rng.randbytes(rng.randint(1024, 65536)))
    return k, new


def inject(scenario, live, fraction, rng):
    files = list_files(live)
    k = max(1, int(len(files) * fraction))
    victims = rng.sample(files, k)
    if scenario == "deletion":
        for n in victims:
            (live / n).unlink()
    elif scenario == "modification":
        for n in victims:
            p = live / n
            data = bytearray(p.read_bytes())
            mid = len(data) // 2
            data[mid:mid + 16] = rng.randbytes(16)
            p.write_bytes(bytes(data) + b"\nunauthorised change\n")
    elif scenario == "corruption":
        for n in victims:
            p = live / n
            st = p.stat()
            data = bytearray(p.read_bytes())
            pos = rng.randrange(len(data))
            data[pos] ^= 1 << rng.randrange(8)
            p.write_bytes(bytes(data))
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
    elif scenario == "addition":
        for i in range(k):
            p = live / rng.choice(SUBDIRS) / f"unexpected_{i:04d}.tmp"
            p.write_bytes(rng.randbytes(rng.randint(512, 32768)))
    elif scenario == "ransomware":
        key = rng.randbytes(32)
        for n in victims:
            p = live / n
            data = p.read_bytes()
            stream = (key * (len(data) // 32 + 1))[:len(data)]
            enc = (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")
            Path(str(p) + ".locked").write_bytes(enc)
            p.unlink()
        (live / "README_RESTORE_FILES.txt").write_text("Your files are encrypted (lab simulation).\n")
    elif scenario == "total_loss":
        shutil.rmtree(live)
        live.mkdir()
        k = len(files)
    else:
        raise ValueError(scenario)
    return k


def record_environment(path, lab):
    info = {
        "date": dt.datetime.now().isoformat(timespec="seconds"),
        "os": first_line(["sh", "-c", ". /etc/os-release && echo $PRETTY_NAME"]),
        "kernel": platform.release(),
        "python": sys.version.split()[0],
        "rsync": first_line(RSYNC + ["--version"]),
        "sha256sum": first_line(["sha256sum", "--version"]),
        "cpu": first_line(["sh", "-c", "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"]),
        "cpu_count": os.cpu_count(),
        "memory": first_line(["sh", "-c", "grep MemTotal /proc/meminfo"]),
        "filesystem": first_line(["sh", "-c", f"df -T '{lab}' | tail -1"]),
        "virtualisation": first_line(["systemd-detect-virt"]),
    }
    with open(path, "w", encoding="utf-8") as f:
        for k, v in info.items():
            f.write(f"{k}: {v}\n")
    return info


def main():
    ap = argparse.ArgumentParser(description="Backup and recovery test pipeline (rsync + sha256sum + Python)")
    ap.add_argument("--lab", default=str(Path.home() / "backup_lab"), help="lab directory")
    ap.add_argument("--sizes", nargs="+", default=list(DATASETS), choices=list(DATASETS))
    ap.add_argument("--scenarios", nargs="+", default=SCENARIOS, choices=SCENARIOS)
    ap.add_argument("--fraction", type=float, default=0.10, help="share of files hit by a fault")
    ap.add_argument("--churn", type=float, default=0.05, help="share of files edited before the incremental backup")
    ap.add_argument("--reps", type=int, default=3, help="repetitions per scenario and restore mode")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--rto", type=float, default=60.0, help="Recovery Time Objective in seconds")
    ap.add_argument("--drop-caches", action="store_true", help="drop page cache before each restore (root)")
    a = ap.parse_args()

    lab = Path(a.lab).expanduser().resolve()
    run_dir = lab / "results" / dt.datetime.now().strftime("run_%Y%m%d_%H%M%S")
    run_dir.mkdir(parents=True)
    log = Logger(run_dir / "run.log")
    env = record_environment(run_dir / "environment.txt", lab)
    log("=" * 72)
    log("Backup & recovery test  |  rsync + sha256sum + Python")
    log(f"OS: {env['os']} | kernel {env['kernel']} | Python {env['python']}")
    log(f"{env['rsync']}")
    log(f"{env['sha256sum']}")
    log(f"sizes={a.sizes} scenarios={a.scenarios} fraction={a.fraction} reps={a.reps} "
        f"seed={a.seed} RTO={a.rto}s drop_caches={a.drop_caches}")
    log("=" * 72)

    bk_rows, rs_rows = [], []
    for size in a.sizes:
        files, mb = DATASETS[size]
        rng = random.Random(f"{a.seed}-{size}")
        work = lab / "work" / size
        safe_rmtree(work, lab)
        live, pristine, backup = work / "live", work / "pristine", work / "backup"
        snap0, snap1 = backup / "snap_000_full", backup / "snap_001_incr"

        log(f"\n### Dataset '{size}': {files} files, ~{mb} MB")
        generate_dataset(live, files, mb, f"{a.seed}-{size}", log)

        m0 = sha256_tree(live)
        write_manifest(m0, run_dir / f"manifest_{size}_full.sha256")
        r = rsync(live, snap0)
        log(f"  FULL backup        {r['seconds']:7.3f}s  files={r['files_transferred']}  "
            f"bytes={r['bytes_transferred']:,}")
        bk_rows.append({"dataset": size, "type": "full", **r})

        changed, added = churn(live, a.churn, rng)
        m1 = sha256_tree(live)
        write_manifest(m1, run_dir / f"manifest_{size}.sha256")
        r = rsync(live, snap1, [f"--link-dest={snap0}"])
        u0, u1 = unique_bytes(snap0, snap1)
        log(f"  INCREMENTAL backup {r['seconds']:7.3f}s  files={r['files_transferred']}  "
            f"bytes={r['bytes_transferred']:,}  (churn: {changed} edited, {added} new; "
            f"new disk space {u1:,} B vs full {u0:,} B)")
        bk_rows.append({"dataset": size, "type": "incremental", **r,
                        "disk_bytes": u1, "changed_files": changed, "added_files": added})
        bk_rows[-2]["disk_bytes"] = u0

        chk = verify(m1, snap1)
        log(f"  snapshot check: {chk['matched']}/{len(m1)} files match manifest")
        rsync(live, pristine, ["--checksum"])

        for sc in a.scenarios:
            for mode in RESTORE_MODES:
                for rep in range(1, a.reps + 1):
                    rsync(pristine, live, ["--checksum"])
                    hit = inject(sc, live, a.fraction, random.Random(f"{a.seed}-{size}-{sc}-{rep}"))
                    pre = verify(m1, live)
                    if a.drop_caches:
                        drop_caches(log)
                    extra = ["--checksum"] if mode == "checksum" else []
                    r = rsync(snap1, live, extra)
                    t0 = time.perf_counter()
                    post = verify(m1, live)
                    vsecs = time.perf_counter() - t0
                    ok = post["missing"] == post["mismatched"] == post["extra"] == 0
                    rs_rows.append({
                        "dataset": size, "files": len(m1), "scenario": sc, "restore_mode": mode,
                        "rep": rep, "affected_files": hit,
                        "damaged_before": pre["missing"] + pre["mismatched"] + pre["extra"],
                        "restore_seconds": round(r["seconds"], 4),
                        "verify_seconds": round(vsecs, 4),
                        "files_transferred": r["files_transferred"],
                        "bytes_transferred": r["bytes_transferred"],
                        "matched": post["matched"], "missing": post["missing"],
                        "mismatched": post["mismatched"], "extra": post["extra"],
                        "within_rto": r["seconds"] <= a.rto,
                        "verdict": "PASS" if ok else "FAIL",
                    })
                    log(f"  {sc:<12} {mode:<8} rep{rep}  hit={hit:<4} restore={r['seconds']:7.3f}s  "
                        f"verify={vsecs:6.3f}s  sent={r['files_transferred']:<4} "
                        f"ok={post['matched']}/{len(m1)} miss={post['missing']} "
                        f"bad={post['mismatched']} extra={post['extra']}  "
                        f"{'PASS' if ok else 'FAIL'}")
                    if not ok:
                        log(f"      e.g. {', '.join(post['bad_files'][:3])}")

    def dump(rows, name):
        if not rows:
            return
        keys = []
        for row in rows:
            keys += [k for k in row if k not in keys]
        with open(run_dir / name, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader(); w.writerows(rows)
    dump(bk_rows, "backup_results.csv")
    dump(rs_rows, "restore_results.csv")

    log("\n" + "=" * 72)
    log("SUMMARY (mean restore time over reps)")
    log(f"{'dataset':<8} {'scenario':<13} {'mode':<9} {'restore s':>10} {'verify s':>9} "
        f"{'pass':>6} {'in RTO':>7}")
    groups = {}
    for r in rs_rows:
        groups.setdefault((r["dataset"], r["scenario"], r["restore_mode"]), []).append(r)
    for (ds, sc, mode), g in groups.items():
        mean = sum(x["restore_seconds"] for x in g) / len(g)
        vmean = sum(x["verify_seconds"] for x in g) / len(g)
        passes = sum(x["verdict"] == "PASS" for x in g)
        rto = sum(x["within_rto"] for x in g)
        log(f"{ds:<8} {sc:<13} {mode:<9} {mean:10.3f} {vmean:9.3f} {passes:>3}/{len(g):<2} {rto:>4}/{len(g):<2}")
    for b in bk_rows:
        log(f"backup {b['dataset']:<7} {b['type']:<12} {b['seconds']:7.3f}s  "
            f"{b['bytes_transferred']:,} B transferred")
    log("=" * 72)
    log(f"Results saved in {run_dir}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""manifest.csv 대로 dig 쿼리를 재생한다 (client VM 에서 실행).

  python3 run_queries.py --manifest out/manifest.csv --server 192.168.56.10 [--speed 1]

- 각 행의 t_offset 시각에 맞춰 `dig @server -b <src_ip>` 로 보낸다 (출발지 IP 로 역할 구분).
- 재전송이 섞이면 건수 3중 확인이 깨지므로 +tries=1 (쿼리 1건 = 패킷 1개).
- 패턴 분석용 데이터는 --speed 1 유지 (비콘 주기·DGA 폭주 간격이 그대로 남도록).
- 결과는 --log (기본: manifest 옆 sent_<시각>.csv) 에 행별로 남긴다.
"""
import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import os
import re
import subprocess
import sys
import threading
import time
from collections import Counter

STATUS_RE = re.compile(r"status: (\w+)")


def local_ipv4s():
    out = subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True).stdout
    return set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)/", out))


def send(row, server, timeout):
    q = row["query"] or "."
    cmd = ["dig", f"@{server}", "-b", row["src_ip"], q, row["qtype"],
           "+tries=1", f"+time={timeout}", "+noall", "+comments", "+answer"]
    sent_at = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True)
    m = STATUS_RE.search(p.stdout)
    if m:
        status = m.group(1)
    elif "timed out" in p.stdout + p.stderr or "no servers could be reached" in p.stdout + p.stderr:
        status = "TIMEOUT"
    else:
        status = "ERROR"
    answers = [l.split()[-1] for l in p.stdout.splitlines() if l and not l.startswith(";")]
    return sent_at, status, "|".join(answers)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--server", default="192.168.56.10")
    ap.add_argument("--speed", type=float, default=1.0, help="재생 배속 (패턴 분석용은 1)")
    ap.add_argument("--timeout", type=int, default=2)
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--log", default=None)
    a = ap.parse_args()

    rows = list(csv.DictReader(open(a.manifest, encoding="utf-8")))
    need = sorted({r["src_ip"] for r in rows})
    missing = [ip for ip in need if ip not in local_ipv4s()]
    if missing:
        print("이 VM 에 없는 출발지 IP:", ", ".join(missing), file=sys.stderr)
        for ip in missing:
            print(f"  sudo ip addr add {ip}/24 dev enp0s8", file=sys.stderr)
        sys.exit(2)

    log = a.log or os.path.join(os.path.dirname(os.path.abspath(a.manifest)),
                                f"sent_{dt.datetime.now():%Y%m%d-%H%M%S}.csv")
    lock = threading.Lock()
    fo = open(log, "w", newline="", encoding="utf-8")
    w = csv.writer(fo)
    w.writerow(["seq", "sent_at", "lag_ms", "src_ip", "query", "qtype", "scenario", "status", "answers"])
    stats = Counter()
    lags = []
    span = float(rows[-1]["t_offset"]) / a.speed if rows else 0
    print(f"{len(rows)}건 재생 시작 → @{a.server}  (배속 {a.speed}, 약 {span:.0f}초)", flush=True)

    def job(row, due):
        sent_at, status, ans = send(row, a.server, a.timeout)
        lag = (sent_at - due) * 1000
        with lock:
            stats[status] += 1
            lags.append(lag)
            w.writerow([row["seq"], f"{sent_at:.6f}", f"{lag:.1f}", row["src_ip"], row["query"], row["qtype"],
                        row["scenario"], status, ans])

    t0 = time.time() + 1.0
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = []
        for i, row in enumerate(rows, 1):
            due = t0 + float(row["t_offset"]) / a.speed
            wait = due - time.time()
            if wait > 0:
                time.sleep(wait)
            futs.append(ex.submit(job, row, due))
            if i % 100 == 0:
                print(f"  {i}/{len(rows)} 전송", flush=True)
        for f in futs:
            f.result()
    fo.close()
    lags.sort()
    p50 = lags[len(lags) // 2] if lags else 0
    p99 = lags[int(len(lags) * 0.99)] if lags else 0
    print(f"전송 {sum(stats.values())}건 완료  응답상태 {dict(stats)}  예정시각 대비 지연 p50 {p50:.0f}ms / p99 {p99:.0f}ms")
    print(f"행별 기록: {log}")


if __name__ == "__main__":
    main()

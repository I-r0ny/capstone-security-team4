#!/usr/bin/env python3
"""Zeek dns.log (TSV / JSON / .gz) → 탐지기 입력 CSV, manifest 가 있으면 정답(gt_*) 컬럼 부착.

  python3 zeek_to_csv.py runs/X/dns.log -o runs/X/dns_logs.csv \
          --manifest testbed/out/manifest.csv --server-ip 192.168.56.10

정답 매칭: (출발지 IP, 정규화 도메인, qtype 번호) 가 같은 행끼리 시간 순서대로 1:1.
manifest 에 없는 로그 행(OS 백그라운드 조회 등)은 gt_label='unlabeled'.
"""
import argparse
import csv
import datetime as dt
import gzip
import json
import sys
from collections import Counter, defaultdict, deque

KST = dt.timezone(dt.timedelta(hours=9))
QTYPE_NUM = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
             "SRV": 33, "SVCB": 64, "HTTPS": 65, "ANY": 255}
FIELDS = ["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "trans_id",
          "query_name", "query_type", "rcode", "answers", "ttl", "rtt", "uid",
          "gt_label", "gt_scenario", "gt_reasons", "gt_seq"]
ROOT_FORMS = {"", "-", ".", "<root>", "(empty)"}


def norm(q):
    q = (q or "").strip()
    return "" if q.lower() in ROOT_FORMS else q.lower().rstrip(".")


def read_zeek(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8", errors="replace") as f:
        first = f.readline()
        f.seek(0)
        if first.lstrip().startswith("{"):
            fmt = "JSON"
            recs = [json.loads(l) for l in f if l.strip()]
        else:
            fmt = "TSV"
            fields, sep, setsep, recs = None, "\t", ",", []
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#separator"):
                    sep = line.split(" ", 1)[1].encode().decode("unicode_escape")
                elif line.startswith("#set_separator"):
                    setsep = line.split(sep, 1)[1]
                elif line.startswith("#fields"):
                    fields = line.split(sep)[1:]
                elif line.startswith("#") or not line:
                    continue
                else:
                    vals = line.split(sep)
                    rec = {}
                    for k, v in zip(fields, vals):
                        if v == "-":
                            continue
                        if k in ("answers", "TTLs"):
                            rec[k] = [] if v == "(empty)" else v.split(setsep)
                        else:
                            rec[k] = "" if v == "(empty)" else v
                    recs.append(rec)
    return fmt, recs


def to_row(r):
    ts = dt.datetime.fromtimestamp(float(r["ts"]), KST).isoformat(timespec="milliseconds")
    ttls = r.get("TTLs") or []
    rcode = r.get("rcode_name") or ("NO_RESPONSE" if "rcode" not in r else str(r["rcode"]))
    return {
        "timestamp": ts, "src_ip": r.get("id.orig_h", ""), "src_port": r.get("id.orig_p", ""),
        "dst_ip": r.get("id.resp_h", ""), "dst_port": r.get("id.resp_p", ""), "proto": r.get("proto", ""),
        "trans_id": r.get("trans_id", ""), "query_name": r.get("query", ""),
        "query_type": r.get("qtype_name") or str(r.get("qtype", "")), "rcode": rcode,
        "answers": "|".join(map(str, r.get("answers") or [])),
        "ttl": str(int(float(ttls[0]))) if ttls else "", "rtt": r.get("rtt", ""), "uid": r.get("uid", ""),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dnslog")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--manifest")
    ap.add_argument("--server-ip", help="이 서버로 간 질의만 사용 (dnsmasq→업스트림 중복 제거)")
    a = ap.parse_args()

    fmt, recs = read_zeek(a.dnslog)
    recs.sort(key=lambda r: float(r["ts"]))
    print(f"[zeek_to_csv] {a.dnslog}: {len(recs)}행 ({fmt})")
    servers = Counter(r.get("id.resp_h", "?") for r in recs)
    print("  응답 서버별:", ", ".join(f"{k}={v}" for k, v in servers.most_common()))
    if len(servers) > 1:
        print("  [경고] 서버가 여러 개 — Zeek 가 NAT 쪽 질의도 보고 있을 수 있음 (-i enp0s8 / --server-ip 확인)",
              file=sys.stderr)
    if a.server_ip:
        recs = [r for r in recs if r.get("id.resp_h") == a.server_ip]
        print(f"  --server-ip {a.server_ip} 필터 후 {len(recs)}행")

    queues = defaultdict(deque)
    mrows = []
    if a.manifest:
        mrows = list(csv.DictReader(open(a.manifest, encoding="utf-8")))
        for m in sorted(mrows, key=lambda m: float(m["t_offset"])):
            key = (m["src_ip"], norm(m["query"]), QTYPE_NUM.get(m["qtype"].upper(), m["qtype"]))
            queues[key].append(m)

    out, matched = [], 0
    for r in recs:
        row = to_row(r)
        try:
            qnum = int(r.get("qtype", -1))
        except ValueError:
            qnum = -1
        key = (row["src_ip"], norm(row["query_name"]), qnum)
        if queues.get(key):
            m = queues[key].popleft()
            row.update(gt_label=m["label"], gt_scenario=m["scenario"], gt_reasons=m["gt_reasons"], gt_seq=m["seq"])
            matched += 1
        else:
            row.update(gt_label="unlabeled", gt_scenario="unlabeled", gt_reasons="", gt_seq="")
        out.append(row)

    with open(a.output, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(out)

    rc = Counter(r["rcode"] for r in out)
    print(f"  응답코드: {dict(rc.most_common())}")
    if rc.get("NO_RESPONSE"):
        print(f"  [경고] NO_RESPONSE {rc['NO_RESPONSE']}행 — 체크섬 오프로딩이면 Zeek 를 -C 로 실행", file=sys.stderr)
    if a.manifest:
        left = [m for q in queues.values() for m in q]
        print(f"  정답 부착 {matched}/{len(out)}행 (manifest {len(mrows)}건 중 {matched}건 매칭), "
              f"unlabeled {len(out) - matched}행")
        if left:
            print(f"  [경고] manifest 에 있는데 로그에 없는 도메인 {len(left)}건 (캡처 누락?):", file=sys.stderr)
            for m in left[:10]:
                print(f"     seq={m['seq']} {m['src_ip']} {m['query'][:70]} {m['qtype']} ({m['scenario']})",
                      file=sys.stderr)
    print(f"  → {a.output} ({len(out)}행)")


if __name__ == "__main__":
    main()

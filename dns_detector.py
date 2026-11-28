#!/usr/bin/env python3

  입력  : zeek_to_csv.py / gen_testdata.py synthetic 이 만드는 CSV (query_name 컬럼 필수)
  출력  : 입력 행 전부 + is_suspicious(0/1) + reasons('NONE' 또는 'A|B', 알파벳순)
  stdout: 탐지된 행 요약
"""
import argparse
import csv
import sys
import time

MAX_DOMAIN_LENGTH = 100
SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "click", "test"}
FORMULA_PREFIX = ("=", "+", "-", "@", "\t", "\r")


def normalize(name):
    return (name or "").strip().lower().rstrip(".")


def check(name):
    d = normalize(name)
    if not d:
        return ["EMPTY_DOMAIN"]
    reasons = []
    if len(d) > MAX_DOMAIN_LENGTH:
        reasons.append("LONG_DOMAIN")
    if d.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        reasons.append("SUSPICIOUS_TLD")
    return sorted(reasons)


def safe_cell(v):
    """CSV 수식 주입 방지: 엑셀에서 수식으로 해석될 셀 앞에 ' 를 붙인다."""
    s = "" if v is None else str(v)
    return "'" + s if s.startswith(FORMULA_PREFIX) else s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    a = ap.parse_args()
    t0 = time.perf_counter()
    n = hits = 0
    with open(a.input, newline="", encoding="utf-8") as fi, open(a.output, "w", newline="", encoding="utf-8") as fo:
        r = csv.DictReader(fi)
        if "query_name" not in (r.fieldnames or []):
            sys.exit("입력 CSV 에 query_name 컬럼이 없음")
        w = csv.DictWriter(fo, fieldnames=list(r.fieldnames) + ["is_suspicious", "reasons"])
        w.writeheader()
        for row in r:
            n += 1
            reasons = check(row["query_name"])
            row["is_suspicious"] = 1 if reasons else 0
            row["reasons"] = "|".join(reasons) if reasons else "NONE"
            if reasons:
                hits += 1
                print(f"[ALERT] {row.get('timestamp', '')} {row.get('src_ip', '')} "
                      f"{normalize(row['query_name'])[:80]!r} {row['reasons']}")
            w.writerow({k: safe_cell(v) for k, v in row.items()})
    dt = time.perf_counter() - t0
    print(f"[SUMMARY] rows={n} alerts={hits} elapsed={dt:.2f}s ({n / dt if dt else 0:,.0f} rows/s)", file=sys.stderr)


if __name__ == "__main__":
    main()

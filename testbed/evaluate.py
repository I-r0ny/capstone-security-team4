#!/usr/bin/env python3
"""탐지 결과(dns_alerts.csv) vs 정답(gt_*) 평가.

  python3 evaluate.py results/dns_alerts.csv

[1] 규칙 일치 검사 : 탐지기 reasons == gt_reasons ?  (불일치 0 = 탐지 로직이 명세대로 동작)
[2] 혼동 행렬      : label malicious/benign 기준 TP·FP·FN·TN (unlabeled 는 정상 소음으로 따로 표시)
[3] 시나리오별     : 탐지율과 '현재 규칙에서' 판정
[1] 에 불일치가 있으면 종료 코드 1.
"""
import argparse
import csv
import sys
from collections import Counter, defaultdict

FORMULA_PREFIX = ("=", "+", "-", "@")


def rset(s):
    s = (s or "").strip()
    return frozenset() if s in ("", "NONE") else frozenset(x for x in s.split("|") if x)


def fmt(s):
    return "|".join(sorted(s)) if s else "NONE"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("alerts")
    ap.add_argument("--show", type=int, default=15, help="불일치 예시 출력 개수")
    a = ap.parse_args()
    rows = list(csv.DictReader(open(a.alerts, newline="", encoding="utf-8")))
    if not rows or "reasons" not in rows[0] or "gt_label" not in rows[0]:
        sys.exit("reasons / gt_label 컬럼이 있는 탐지 결과 CSV 가 필요함")

    # [1] 규칙 일치
    checked = [r for r in rows if r["gt_label"] != "unlabeled"]
    mism = [r for r in checked if rset(r["reasons"]) != rset(r["gt_reasons"])]
    print(f"[1] 규칙 일치 검사  대상 {len(checked)}행 → 불일치 {len(mism)}행")
    by = Counter(r["gt_scenario"] for r in mism)
    for sc, n in by.most_common():
        print(f"     {sc}: {n}행")
    for r in mism[: a.show]:
        print(f"     - seq={r.get('gt_seq')} {r['gt_scenario']} {r['query_name'][:60]!r} "
              f"기대={fmt(rset(r['gt_reasons']))} 실제={fmt(rset(r['reasons']))}")

    # [2] 혼동 행렬
    cm = Counter()
    for r in rows:
        lab = r["gt_label"]
        pos = r.get("is_suspicious") in ("1", "True", "true") or bool(rset(r["reasons"]))
        if lab == "malicious":
            cm["TP" if pos else "FN"] += 1
        elif lab == "benign":
            cm["FP" if pos else "TN"] += 1
        elif lab == "unlabeled":
            cm["U_FP" if pos else "U_TN"] += 1
    tp, fp, fn, tn = cm["TP"], cm["FP"], cm["FN"], cm["TN"]
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / (tp + fn) if tp + fn else 0
    fpr = fp / (fp + tn) if fp + tn else 0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    print(f"\n[2] 혼동 행렬 (쿼리 단위, malicious vs benign)")
    print(f"     TP {tp}  FP {fp}  FN {fn}  TN {tn}")
    print(f"     정밀도 {prec:.3f}  재현율(탐지율) {rec:.3f}  오탐률(FPR) {fpr:.4f}  F1 {f1:.3f}")
    if cm["U_FP"] + cm["U_TN"]:
        print(f"     unlabeled(정상 소음) {cm['U_FP'] + cm['U_TN']}행 중 경보 {cm['U_FP']}행")

    # [3] 시나리오별
    print(f"\n[3] 시나리오별")
    agg = defaultdict(lambda: [0, 0, 0, None, Counter()])
    for r in rows:
        g = agg[r["gt_scenario"]]
        g[0] += 1
        g[1] += bool(rset(r["reasons"]))
        g[2] += rset(r["reasons"]) == rset(r["gt_reasons"])
        g[3] = r["gt_label"]
        g[4][fmt(rset(r["reasons"]))] += 1
    print(f"     {'scenario':<22}{'label':<11}{'행':>6}{'경보':>6}{'경보율':>8}  {'명세일치':>6}  실제 reasons")
    for sc in sorted(agg, key=lambda s: (["malicious", "benign", "rule_test", "unlabeled"].index(agg[s][3])
                                         if agg[s][3] in ("malicious", "benign", "rule_test", "unlabeled") else 9, s)):
        n, hit, ok, lab, rc = agg[sc]
        rs = ", ".join(f"{k}×{v}" for k, v in rc.most_common(3))
        print(f"     {sc:<22}{lab:<11}{n:>6}{hit:>6}{hit / n:>8.1%}  {ok:>4}/{n:<4} {rs}")

    # 출력 안전성(수식 주입)
    risky = sum(1 for r in rows for v in r.values() if isinstance(v, str) and v.startswith(FORMULA_PREFIX))
    print(f"\n[4] 출력 CSV 수식 주입 위험 셀: {risky}개" + ("  ← 엑셀로 열 때 주의" if risky else ""))
    sys.exit(1 if mism else 0)


if __name__ == "__main__":
    main()

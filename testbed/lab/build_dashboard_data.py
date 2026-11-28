#!/usr/bin/env python3
"""테스트 실행 폴더들의 결과를 대시보드용 CSV 로 모은다.
  build_dashboard_data.py --a runs/A-... --b runs/B-... --s300 runs/S-synthetic/rule300 --s24 runs/S-synthetic/perf -o dashboard
"""
import argparse
import csv
import json
import os
import re
from collections import Counter

SC_KO = {"benign_popular": "정상 인기 도메인", "benign_ptr": "정상 PTR 역조회", "benign_fp_tld": "정상인데 의심 TLD",
         "root_ns_query": "루트(.) NS 질의", "susp_tld_random": "의심 TLD 피싱형", "c2_beacon": "C2 비콘 (15초 주기)",
         "dns_tunnel": "DNS 터널링", "dns_tunnel_susp_tld": "터널링 + 의심 TLD", "dga_nxdomain": "DGA (NXDOMAIN 폭주)",
         "typosquat": "타이포·동형이의 도메인", "boundary_len100": "경계: 정확히 100자", "boundary_len101": "경계: 101자",
         "boundary_label63": "경계: 라벨 63자", "unlabeled": "OS 백그라운드 (라벨 없음)", "edge_case": "입력 처리 edge case"}
LAB_KO = {"malicious": "악성", "benign": "정상", "rule_test": "규칙 시험", "unlabeled": "라벨 없음"}
ROLE = {"192.168.56.20": "관리자 (경계 테스트)", "192.168.56.21": "일반 사용자", "192.168.56.22": "일반 사용자",
        "192.168.56.26": "일반 사용자", "192.168.56.27": "일반 사용자", "192.168.56.23": "C2 비콘 감염",
        "192.168.56.24": "DGA 감염", "192.168.56.25": "DNS 터널링"}
ORDER = ["dga_nxdomain", "typosquat", "c2_beacon", "dns_tunnel", "dns_tunnel_susp_tld", "susp_tld_random",
         "benign_fp_tld", "root_ns_query", "benign_popular", "benign_ptr", "unlabeled",
         "boundary_len100", "boundary_len101", "boundary_label63", "edge_case"]


def rset(s):
    s = (s or "").strip()
    return frozenset() if s in ("", "NONE") else frozenset(s.split("|"))


def pct(n, d, nd=1):
    return f"{100 * n / d:.{nd}f}" if d else ""


def kv_counts(path):
    out = {}
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            m = re.match(r"(.+?)\s*:\s*(\d+)\s*$", line.strip())
            if m:
                out[m.group(1).strip()] = int(m.group(2))
    return out


def rows_per_s(path):
    if os.path.exists(path):
        m = re.search(r"\(([\d,]+) rows/s\)", open(path, encoding="utf-8").read())
        if m:
            return m.group(1).replace(",", "")
    return ""


def run_summary(run_id, name, kind, duration, brate, capture, conf, d, alerts_name="dns_alerts.csv"):
    alerts = list(csv.DictReader(open(os.path.join(d, alerts_name), encoding="utf-8")))
    an = json.load(open(os.path.join(d, "analysis.json"), encoding="utf-8")) if os.path.exists(
        os.path.join(d, "analysis.json")) else None
    c = kv_counts(os.path.join(d, "counts.txt"))
    z = open(os.path.join(d, "zeek_to_csv.txt"), encoding="utf-8").read() if os.path.exists(
        os.path.join(d, "zeek_to_csv.txt")) else ""
    miss = re.search(r"로그에 없는 도메인 (\d+)건", z)
    unl = re.search(r"unlabeled (\d+)행", z)
    mat = re.search(r"정답 부착 (\d+)/", z)
    mism = sum(1 for r in alerts if r["gt_label"] != "unlabeled" and rset(r["reasons"]) != rset(r["gt_reasons"]))
    cm = Counter()
    for r in alerts:
        pos = bool(rset(r["reasons"]))
        if r["gt_label"] == "malicious":
            cm["tp" if pos else "fn"] += 1
        elif r["gt_label"] == "benign":
            cm["fp" if pos else "tn"] += 1
    row = {"run_id": run_id, "run_name": name, "data_kind": kind, "duration_s": duration, "benign_rate": brate,
           "capture": capture, "dnsmasq_conf": conf,
           "sent": c.get("run_queries 전송", ""), "os_noise": c.get("OS 소음 전송(os_noise)", ""),
           "dnsmasq_queries": c.get("dnsmasq query[ 건수", ""), "zeek_rows": c.get("Zeek dns.log 행", ""),
           "csv_rows": c.get("zeek_to_csv 변환 행", len(alerts)), "matched": mat.group(1) if mat else "",
           "unlabeled": unl.group(1) if unl else "", "missing": miss.group(1) if miss else ("0" if z else ""),
           "no_response": sum(1 for r in alerts if r["rcode"] == "NO_RESPONSE") if z else "",
           "rule_mismatch": mism, **{k: cm[k] for k in ("tp", "fp", "fn", "tn")},
           "recall_pct": pct(cm["tp"], cm["tp"] + cm["fn"]), "fpr_pct": pct(cm["fp"], cm["fp"] + cm["tn"], 2),
           "precision_pct": pct(cm["tp"], cm["tp"] + cm["fp"]),
           "detector_rows_per_s": rows_per_s(os.path.join(d, "detector.err")), "total_rows": len(alerts),
           "malicious_rows": cm["tp"] + cm["fn"], "benign_rows": cm["fp"] + cm["tn"]}
    if c:
        row["counts_match"] = "일치" if (c.get("run_queries 전송", 0) + c.get("OS 소음 전송(os_noise)", 0)
                                         == c.get("dnsmasq query[ 건수") == c.get("zeek_to_csv 변환 행")) else "불일치"
    else:
        row["counts_match"] = ""
    if an and "dnsmasq" in an:
        row["leaked_queries"] = an["dnsmasq"]["leaked_queries"]
        row["leaked_names"] = an["dnsmasq"]["leaked_malicious_names"]
    else:
        row["leaked_queries"] = row["leaked_names"] = ""
    if an:
        p = an["rules"]["proposed"]
        row.update(v2_tp=p["TP"], v2_fp=p["FP"], v2_fn=p["FN"], v2_tn=p["TN"],
                   v2_recall_pct=pct(p["TP"], p["TP"] + p["FN"]), v2_fpr_pct=pct(p["FP"], p["FP"] + p["TN"], 2),
                   v2_precision_pct=pct(p["TP"], p["TP"] + p["FP"]))
    return row, alerts, an


def scenario_rows(run_id, alerts, an):
    agg = {}
    for r in alerts:
        g = agg.setdefault(r["gt_scenario"], {"label": r["gt_label"], "rows": 0, "alerts": 0, "match": 0,
                                              "exp": Counter(), "act": Counter()})
        g["rows"] += 1
        g["alerts"] += bool(rset(r["reasons"]))
        g["match"] += rset(r["reasons"]) == rset(r["gt_reasons"])
        g["exp"][r["gt_reasons"] or "-"] += 1
        g["act"][r["reasons"] or "NONE"] += 1
    prop = an["rules"]["proposed"]["by_scenario"] if an else {}
    out = []
    for sc in sorted(agg, key=lambda s: ORDER.index(s) if s in ORDER else 99):
        g = agg[sc]
        lab = g["label"]
        if lab == "malicious":
            verdict = "탐지" if g["alerts"] == g["rows"] else ("미탐" if g["alerts"] == 0 else "부분 탐지")
        elif lab in ("benign", "unlabeled"):
            verdict = "오탐" if g["alerts"] else "정상"
        else:
            verdict = f"명세 일치 {g['match']}/{g['rows']}"
        pa = prop.get(sc, {}).get("flagged", "")
        out.append({"run_id": run_id, "scenario": sc, "scenario_ko": SC_KO.get(sc, sc), "label": lab,
                    "label_ko": LAB_KO.get(lab, lab), "rows": g["rows"], "alerts_current": g["alerts"],
                    "alerts_proposed": pa, "current_pct": pct(g["alerts"], g["rows"]),
                    "proposed_pct": pct(pa, g["rows"]) if pa != "" else "", "spec_match": g["match"],
                    "expected_reasons": g["exp"].most_common(1)[0][0] if lab != "unlabeled" else "-",
                    "actual_reasons": ", ".join(f"{k} ×{v}" for k, v in g["act"].most_common(3)),
                    "verdict": verdict})
    return out


def write(path, rows, fields=None):
    fields = fields or list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"  {path}: {len(rows)}행")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True)
    ap.add_argument("--b", required=True)
    ap.add_argument("--s300", required=True)
    ap.add_argument("--s24", required=True)
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    ra, al_a, an_a = run_summary("A", "실트래픽 5분 (가이드 4절 그대로)", "실트래픽", 300, 1,
                                 "Zeek 실시간 캡처 (-C -i enp0s8)", "가이드 원본 (local= 없음)", a.a)
    rb, al_b, an_b = run_summary("B", "실트래픽 30분 (오탐률 측정)", "실트래픽", 1800, 3,
                                 "tcpdump → Zeek 오프라인 (-C -r)", "누출 보완 (local= 추가)", a.b)
    rs, al_s, an_s = run_summary("S300", "합성 5분 (규칙 기능 검증)", "합성", 300, 1, "VM 없이 직접 생성", "-", a.s300,
                                 "syn_alerts.csv")
    r24, al_24, _ = run_summary("S24h", "합성 24시간 (성능·부하)", "합성", 86400, 3, "VM 없이 직접 생성", "-", a.s24,
                                "perf_alerts.csv")
    runs = [ra, rb, rs, r24]
    fields = ["run_id", "run_name", "data_kind", "duration_s", "benign_rate", "capture", "dnsmasq_conf", "total_rows",
              "sent", "os_noise", "dnsmasq_queries", "zeek_rows", "csv_rows", "matched", "unlabeled", "missing",
              "no_response", "counts_match", "leaked_queries", "leaked_names", "rule_mismatch", "tp", "fp", "fn", "tn",
              "recall_pct", "fpr_pct", "precision_pct", "malicious_rows", "benign_rows", "v2_tp", "v2_fp", "v2_fn", "v2_tn", "v2_recall_pct",
              "v2_fpr_pct", "v2_precision_pct", "detector_rows_per_s"]
    write(os.path.join(a.out, "runs_summary.csv"), runs, fields)

    sc = scenario_rows("A", al_a, an_a) + scenario_rows("B", al_b, an_b) + scenario_rows("S300", al_s, an_s)
    write(os.path.join(a.out, "scenario_results.csv"), sc)

    pm = [{"minute": m["minute"] + 1, "total": sum(m.get(k, 0) for k in ("benign", "malicious", "unlabeled", "rule_test")),
           "benign": m.get("benign", 0), "malicious": m.get("malicious", 0), "unlabeled": m.get("unlabeled", 0),
           "alert_current": m.get("alert_current", 0), "alert_proposed": m.get("alert_proposed", 0),
           "nxdomain": m.get("nxdomain", 0)} for m in an_b["per_minute"]]
    write(os.path.join(a.out, "per_minute.csv"), pm)

    prof = []
    for src, p in an_b["profiles"].items():
        prof.append({"src_ip": src, "role": ROLE.get(src, "?"), "queries": p["queries"], "unique": p["unique"],
                     "nxdomain_pct": f"{100 * p['nxdomain_ratio']:.1f}", "txt_pct": f"{100 * p['txt_ratio']:.1f}",
                     "avg_len": p["avg_len"], "max_len": p["max_len"], "entropy": p["avg_left_entropy"],
                     "max_q_15s": p["max_q_15s"], "top_domain": p["top_domain"], "top_count": p["top_count"],
                     "interval_mean": p["top_interval_mean"] if p["top_interval_mean"] is not None else "",
                     "interval_cv": p["top_interval_cv"] if p["top_interval_cv"] is not None else "",
                     "bytes_out_per_flow": p["bytes_out_per_flow"] if p["bytes_out_per_flow"] is not None else "",
                     "alerts_current": p["alerts_current"]})
    write(os.path.join(a.out, "profiles.csv"), prof)

    s = an_b["signals"]
    c2, dga, tun, tx = s["c2_beacon"], s["dga_nxdomain"], s["dns_tunnel"], s["dns_tunnel_susp_tld"]
    bursts = dga["bursts"]
    noc = json.load(open(os.path.join(a.a, "checksum.json"), encoding="utf-8"))
    sig = [
        {"id": "c2_interval", "item": "C2 비콘 간격 평균", "expected": "15초 (±0.5초 지터)",
         "measured": f"{c2['interval_mean']:.2f}초 (범위 {c2['interval_min']:.2f}~{c2['interval_max']:.2f})",
         "result": "일치" if abs(c2["interval_mean"] - 15) < 0.2 and c2["interval_min"] >= 14.4 and c2["interval_max"] <= 15.6 else "불일치"},
        {"id": "dga_burst", "item": "DGA 폭주", "expected": f"5분마다 15초 안에 30건 ×{len(bursts)}",
         "measured": f"{len(bursts)}회, 회당 " + (f"{bursts[0]['count']}건" if len({b['count'] for b in bursts}) == 1 else
                                                f"{min(b['count'] for b in bursts)}~{max(b['count'] for b in bursts)}건") + ", "
                     f"최대 {max(b['span_s'] for b in bursts):.1f}초",
         "result": "일치" if all(b["count"] == 30 and b["span_s"] <= 15 for b in bursts) else "불일치"},
        {"id": "dga_rcode", "item": "DGA 응답코드", "expected": "전부 NXDOMAIN",
         "measured": ", ".join(f"{k} {v}" for k, v in dga["rcode"].items()),
         "result": "일치" if set(dga["rcode"]) == {"NXDOMAIN"} else "불일치"},
        {"id": "tunnel_len", "item": "터널 도메인 길이", "expected": "100자 초과, 라벨 40~63자",
         "measured": f"{min(tun['len_min'], tx['len_min'])}~{max(tun['len_max'], tx['len_max'])}자, 라벨 "
                     f"{min(tun['label_len_min'], tx['label_len_min'])}~{max(tun['label_len_max'], tx['label_len_max'])}자",
         "result": "일치" if min(tun["len_min"], tx["len_min"]) > 100 and min(tun["label_len_min"], tx["label_len_min"]) >= 40 else "불일치"},
        {"id": "tunnel_entropy", "item": "터널 첫 라벨 엔트로피", "expected": "정상보다 뚜렷이 높음 (base32 ≈ 4.5~5 bit)",
         "measured": f"{tun['avg_entropy']:.2f} bit (정상 {s['benign_popular']['avg_entropy']:.2f})",
         "result": "일치" if tun["avg_entropy"] > 4 else "불일치"},
        {"id": "benign_rcode", "item": "정상 트래픽 응답", "expected": "NXDOMAIN 없음",
         "measured": ", ".join(f"{k} {v}" for k, v in s["benign_popular"]["rcode"].items()),
         "result": "일치" if "NXDOMAIN" not in s["benign_popular"]["rcode"] else "불일치"},
        {"id": "leak_asis", "item": "업스트림 누출 — 가이드 원본 설정 (5분)", "expected": "0건 (안전 원칙)",
         "measured": f"{ra['leaked_queries']}건 (TXT 터널 질의 {ra['leaked_names']}개 이름)",
         "result": "일치" if ra["leaked_queries"] == 0 else "불일치"},
        {"id": "leak_fixed", "item": "업스트림 누출 — local= 보완 설정 (30분)", "expected": "0건",
         "measured": f"{rb['leaked_queries']}건", "result": "일치" if rb["leaked_queries"] == 0 else "불일치"},
        {"id": "checksum", "item": "Zeek -C 없이 같은 pcap 분석", "expected": "패킷 버림 → 행 수 부족 (가이드 7절)",
         "measured": f"dns.log {noc['noC_rows']}행 / -C 사용 시 {noc['C_rows']}행",
         "result": "재현" if noc["noC_rows"] < noc["C_rows"] else "미재현"},
        {"id": "root_query", "item": "Zeek 의 루트(.) 질의 표기", "expected": "query 빈 값 → EMPTY_DOMAIN 오탐 (가이드 6절)",
         "measured": f"빈 query {noc['root_empty']}행 중 EMPTY_DOMAIN {noc['root_flagged']}행",
         "result": "재현" if noc["root_flagged"] else "미재현"},
    ]
    write(os.path.join(a.out, "signals.csv"), sig)


if __name__ == "__main__":
    main()

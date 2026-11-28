#!/usr/bin/env python3

import argparse
import csv
import datetime as dt
import gzip
import json
import math
import re
import statistics as st
from collections import Counter, defaultdict, deque

BRANDS = ["naver", "google", "kakao", "apple", "microsoft", "daum", "coupang", "youtube", "icloud",
          "netflix", "shinhan", "kbstar", "toss", "hometax", "instagram", "github"]
LEGIT = {"naver.com", "naver.net", "google.com", "kakao.com", "apple.com", "microsoft.com", "daum.net",
         "coupang.com", "youtube.com", "icloud.com", "netflix.com", "shinhan.com", "kbstar.com", "toss.im",
         "instagram.com", "github.com"}
PHISH_WORDS = ["login", "secure", "account", "verify", "update", "auth", "support", "wallet"]
ALLOW_SUSP_TLD = {"abc.xyz", "nic.xyz", "nic.top"}          # 의심 TLD 지만 알려진 정상
SECOND_LEVEL = {"co.kr", "go.kr", "ac.kr", "or.kr", "ne.kr", "re.kr", "pe.kr", "co.jp", "co.uk", "com.cn"}
CONFUSABLE = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
                            "ӏ": "l", "ј": "j", "ԁ": "d", "ɡ": "g", "ո": "n", "ѕ": "s", "ԛ": "q", "ԝ": "w",
                            "ν": "v", "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "τ": "t"})


def norm(q):
    q = (q or "").strip().lower()
    if q.startswith("'"):          # 탐지기의 CSV 수식 주입 방지 접두어 제거
        q = q[1:]
    return q.rstrip(".")


def reg_domain(d):
    p = d.split(".")
    if len(p) >= 3 and ".".join(p[-2:]) in SECOND_LEVEL:
        return ".".join(p[-3:])
    return ".".join(p[-2:]) if len(p) >= 2 else d


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def osa(a, b):
    """Damerau-Levenshtein(OSA) 거리"""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def ts_of(s):
    return dt.datetime.fromisoformat(s).timestamp()


def rset(s):
    s = (s or "").strip()
    return frozenset() if s in ("", "NONE") else frozenset(s.split("|"))


# ── 후보 규칙 ─────────────────────────────────────────────────────────────────
def typosquat_reason(d):
    rd = reg_domain(d)
    if rd in LEGIT:
        return None
    sld = rd.split(".")[0]
    if sld.startswith("xn--"):
        try:
            uni = sld.encode().decode("idna")
        except Exception:
            return "IDN_HOMOGRAPH"
        skel = uni.translate(CONFUSABLE)
        if any(osa(skel, b) <= 1 for b in BRANDS) or not uni.isascii():
            return "IDN_HOMOGRAPH"
    for b in BRANDS:
        if sld != b and len(sld) >= 4 and osa(sld, b) <= 1:
            return "TYPOSQUAT"
        if b in sld and any(w in sld for w in PHISH_WORDS):
            return "TYPOSQUAT"
    return None


def simulate_v2(rows):
    """현재 규칙 결과(reasons)에 후보 규칙을 더한 결과. 실시간 처리처럼 '그 시점까지 본 로그'만 사용."""
    out = []
    nx_win = defaultdict(deque)               # src → 최근 60초 NXDOMAIN (t, name)
    seen = defaultdict(list)                  # (src, name) → 타임스탬프들
    tun = defaultdict(deque)                  # (src, reg_domain) → 최근 300초 (t, sub)
    for r in rows:
        t = ts_of(r["timestamp"])
        d = norm(r["query_name"])
        cur = set(rset(r["reasons"]))
        v2 = set(cur)
        # FP 보정
        if "EMPTY_DOMAIN" in v2 and d == "" and r["query_type"] == "NS" and r["rcode"] == "NOERROR":
            v2.discard("EMPTY_DOMAIN")                    # 루트 NS 질의는 정상 동작
        if "SUSPICIOUS_TLD" in v2 and reg_domain(d) in ALLOW_SUSP_TLD:
            v2.discard("SUSPICIOUS_TLD")                  # 허용목록
        src = r["src_ip"]
        # R1 NXDOMAIN 폭주: 같은 출발지 60초 안에 서로 다른 NXDOMAIN 10건 이상
        if r["rcode"] == "NXDOMAIN":
            q = nx_win[src]
            q.append((t, d))
            while q and t - q[0][0] > 60:
                q.popleft()
            if len({n for _, n in q}) >= 10:
                v2.add("NXDOMAIN_BURST")
        # R2 주기 비콘: 같은 (출발지, 도메인) 6번째부터 최근 5개 간격 CV ≤ 0.1
        ts = seen[(src, d)]
        ts.append(t)
        if len(ts) >= 6 and d:
            iv = [b - a for a, b in zip(ts[-6:-1], ts[-5:])]
            m = st.mean(iv)
            if m >= 5 and st.pstdev(iv) / m <= 0.1:
                v2.add("PERIODIC_BEACON")
        # R3 타이포스쿼팅 / IDN 동형이의
        tr = typosquat_reason(d) if d else None
        if tr:
            v2.add(tr)
        # R4 터널 휴리스틱: 같은 상위 도메인으로 300초 안에 고유 하위이름 10개 이상 + 높은 엔트로피
        if d.count(".") >= 2:
            rd = reg_domain(d)
            sub = d[: -len(rd) - 1]
            q = tun[(src, rd)]
            q.append((t, sub))
            while q and t - q[0][0] > 300:
                q.popleft()
            subs = {s for _, s in q}
            if len(subs) >= 10 and st.mean(entropy(s.replace(".", "")) for s in subs) >= 3.5:
                v2.add("TUNNEL_PATTERN")
        out.append(sorted(v2))
    return out


def confusion(rows, flags):
    cm = Counter()
    per = defaultdict(lambda: [0, 0, ""])
    for r, f in zip(rows, flags):
        pos = bool(f)
        lab = r["gt_label"]
        if lab == "malicious":
            cm["TP" if pos else "FN"] += 1
        elif lab == "benign":
            cm["FP" if pos else "TN"] += 1
        elif lab == "unlabeled":                      # evaluate.py 와 같게: 정상 소음은 따로
            cm["U_FP" if pos else "U_TN"] += 1
        g = per[r["gt_scenario"]]
        g[0] += 1
        g[1] += pos
        g[2] = lab
    tp, fp, fn, tn = cm["TP"], cm["FP"], cm["FN"], cm["TN"]
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / (tp + fn) if tp + fn else 0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "precision": round(prec, 4), "recall": round(rec, 4),
            "fpr": round(fp / (fp + tn), 5) if fp + tn else 0,
            "f1": round(2 * prec * rec / (prec + rec), 4) if prec + rec else 0,
            "unlabeled": cm["U_FP"] + cm["U_TN"], "unlabeled_flagged": cm["U_FP"],
            "by_scenario": {k: {"label": v[2], "rows": v[0], "flagged": v[1]} for k, v in per.items()}}


# ── 로그 읽기 ─────────────────────────────────────────────────────────────────
def read_zeek_json_or_tsv(path):
    op = gzip.open if path.endswith(".gz") else open
    recs, fields = [], None
    with op(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line.startswith("{"):
                recs.append(json.loads(line))
            elif line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
            elif not line.startswith("#") and fields and line.strip():
                recs.append({k: v for k, v in zip(fields, line.rstrip("\n").split("\t")) if v != "-"})
    return recs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alerts", required=True, help="dns_detector 출력 (gt_* 포함)")
    ap.add_argument("--conn", help="Zeek conn.log")
    ap.add_argument("--dnsmasq-log")
    ap.add_argument("--manifest")
    ap.add_argument("-o", "--output", required=True)
    a = ap.parse_args()

    rows = list(csv.DictReader(open(a.alerts, encoding="utf-8")))
    rows.sort(key=lambda r: r["timestamp"])
    t0 = ts_of(rows[0]["timestamp"])
    res = {"rows": len(rows), "start": rows[0]["timestamp"], "end": rows[-1]["timestamp"]}

    # 1) 출발지 프로파일
    by_src = defaultdict(list)
    for r in rows:
        by_src[r["src_ip"]].append(r)
    conn_by_src = defaultdict(lambda: Counter())
    if a.conn:
        for c in read_zeek_json_or_tsv(a.conn):
            s = conn_by_src[c.get("id.orig_h")]
            s["flows"] += 1
            s["orig_bytes"] += int(c.get("orig_bytes") or 0)
            s["resp_bytes"] += int(c.get("resp_bytes") or 0)
            s["orig_pkts"] += int(c.get("orig_pkts") or 0)
            s["state_" + c.get("conn_state", "?")] += 1
    prof = {}
    for src, rs in sorted(by_src.items()):
        names = [norm(r["query_name"]) for r in rs]
        ts = [ts_of(r["timestamp"]) for r in rs]
        win, mx, j = deque(), 0, 0
        for t in ts:
            win.append(t)
            while win and t - win[0] > 15:
                win.popleft()
            mx = max(mx, len(win))
        top, topn = Counter(names).most_common(1)[0]
        tt = [ts_of(r["timestamp"]) for r in rs if norm(r["query_name"]) == top]
        iv = [b - a for a, b in zip(tt, tt[1:])]
        cv = (st.pstdev(iv) / st.mean(iv)) if len(iv) >= 2 and st.mean(iv) > 0 else None
        left = [n.split(".")[0] for n in names if n]
        c = conn_by_src.get(src, {})
        prof[src] = {
            "queries": len(rs), "unique": len(set(names)),
            "labels": dict(Counter(r["gt_label"] for r in rs)),
            "scenarios": dict(Counter(r["gt_scenario"] for r in rs).most_common()),
            "nxdomain_ratio": round(sum(r["rcode"] == "NXDOMAIN" for r in rs) / len(rs), 3),
            "txt_ratio": round(sum(r["query_type"] == "TXT" for r in rs) / len(rs), 3),
            "avg_len": round(st.mean(len(n) for n in names), 1), "max_len": max(len(n) for n in names),
            "avg_left_entropy": round(st.mean(entropy(x) for x in left), 2) if left else 0,
            "max_q_15s": mx, "top_domain": top[:60], "top_count": topn,
            "top_interval_mean": round(st.mean(iv), 2) if iv else None,
            "top_interval_cv": round(cv, 3) if cv is not None else None,
            "alerts_current": sum(bool(rset(r["reasons"])) for r in rs),
            "conn_flows": c.get("flows", 0), "bytes_out": c.get("orig_bytes", 0), "bytes_in": c.get("resp_bytes", 0),
            "bytes_out_per_flow": round(c["orig_bytes"] / c["flows"], 1) if c.get("flows") else None,
        }
    res["profiles"] = prof

    # 2) 시나리오 신호 검증
    sig = {}
    sc_rows = defaultdict(list)
    for r in rows:
        sc_rows[r["gt_scenario"]].append(r)
    if sc_rows.get("c2_beacon"):
        tt = sorted(ts_of(r["timestamp"]) for r in sc_rows["c2_beacon"])
        iv = [b - a for a, b in zip(tt, tt[1:])]
        sig["c2_beacon"] = {"n": len(tt), "interval_mean": round(st.mean(iv), 3), "interval_sd": round(st.pstdev(iv), 3),
                            "interval_min": round(min(iv), 3), "interval_max": round(max(iv), 3),
                            "rcode": dict(Counter(r["rcode"] for r in sc_rows["c2_beacon"]))}
    if sc_rows.get("dga_nxdomain"):
        tt = sorted(ts_of(r["timestamp"]) for r in sc_rows["dga_nxdomain"])
        bursts, cur = [], [tt[0]]
        for t in tt[1:]:
            if t - cur[-1] > 30:
                bursts.append(cur)
                cur = []
            cur.append(t)
        bursts.append(cur)
        sig["dga_nxdomain"] = {"n": len(tt), "bursts": [{"count": len(b), "span_s": round(b[-1] - b[0], 2)} for b in bursts],
                               "unique_names": len({norm(r["query_name"]) for r in sc_rows["dga_nxdomain"]}),
                               "rcode": dict(Counter(r["rcode"] for r in sc_rows["dga_nxdomain"])),
                               "avg_entropy": round(st.mean(entropy(norm(r["query_name"]).split(".")[0])
                                                            for r in sc_rows["dga_nxdomain"]), 2)}
    for sc in ("dns_tunnel", "dns_tunnel_susp_tld"):
        if sc_rows.get(sc):
            ns = [norm(r["query_name"]) for r in sc_rows[sc]]
            labs = [len(l) for n in ns for l in n.split(".")[:-3]]
            sig[sc] = {"n": len(ns), "len_min": min(map(len, ns)), "len_max": max(map(len, ns)),
                       "label_len_min": min(labs), "label_len_max": max(labs),
                       "avg_entropy": round(st.mean(entropy(n.split(".")[0]) for n in ns), 2),
                       "qtype": dict(Counter(r["query_type"] for r in sc_rows[sc])),
                       "rcode": dict(Counter(r["rcode"] for r in sc_rows[sc]))}
    ben = sc_rows.get("benign_popular", [])
    if ben:
        sig["benign_popular"] = {"n": len(ben), "rcode": dict(Counter(r["rcode"] for r in ben)),
                                 "avg_entropy": round(st.mean(entropy(norm(r["query_name"]).split(".")[0]) for r in ben), 2),
                                 "max_len": max(len(norm(r["query_name"])) for r in ben)}
    res["signals"] = sig

    # 3) 안전 원칙 — forward 된 이름 중 시나리오 악성 도메인
    if a.dnsmasq_log:
        fw = Counter()
        n_query = n_fw = n_cfg = 0
        for line in open(a.dnsmasq_log, encoding="utf-8", errors="replace"):
            if "query[" in line:
                n_query += 1
            m = re.search(r" forwarded (\S+) to ", line)
            if m:
                n_fw += 1
                fw[m.group(1).lower().rstrip(".")] += 1
            if " config " in line:
                n_cfg += 1
        bad = {}
        if a.manifest:
            mal = {}
            for m in csv.DictReader(open(a.manifest, encoding="utf-8")):
                if m["label"] != "benign":
                    mal[norm(m["query"])] = m["scenario"]
            bad = {n: {"count": c, "scenario": mal[n]} for n, c in fw.items() if n in mal}
        res["dnsmasq"] = {"query_lines": n_query, "forwarded": n_fw, "config_answers": n_cfg,
                          "leaked_malicious_names": len(bad), "leaked_queries": sum(v["count"] for v in bad.values()),
                          "leaked_by_scenario": dict(Counter(v["scenario"] for v in bad.values())),
                          "leak_examples": list(bad)[:5]}

    # 4) 현재 규칙 vs 보완 규칙
    cur = [sorted(rset(r["reasons"])) for r in rows]
    v2 = simulate_v2(rows)
    res["rules"] = {"current": confusion(rows, cur), "proposed": confusion(rows, v2),
                    "proposed_reason_counts": dict(Counter(x for f in v2 for x in f))}
    fp_examples = Counter()
    for r, f in zip(rows, v2):
        if f and r["gt_label"] in ("benign", "unlabeled"):
            fp_examples[(r["gt_scenario"], norm(r["query_name"])[:50], "|".join(f))] += 1
    res["rules"]["proposed_fp_examples"] = [list(k) + [v] for k, v in fp_examples.most_common(10)]

    # 분 단위 시계열
    series = defaultdict(lambda: Counter())
    for r, f in zip(rows, v2):
        m = int((ts_of(r["timestamp"]) - t0) // 60)
        s = series[m]
        s[r["gt_label"]] += 1
        s["alert_current"] += bool(rset(r["reasons"]))
        s["alert_proposed"] += bool(f)
        s["nxdomain"] += r["rcode"] == "NXDOMAIN"
    res["per_minute"] = [{"minute": m, **series[m]} for m in sorted(series)]

    json.dump(res, open(a.output, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    # 요약 출력
    print(f"[분석] {a.alerts}  {len(rows)}행  {res['start']} ~ {res['end']}")
    print(f"\n 출발지 프로파일")
    print(f"  {'src':<15}{'쿼리':>6}{'고유':>6}{'NX비율':>7}{'TXT':>6}{'평균길이':>8}{'최대':>5}{'엔트로피':>8}"
          f"{'15s최대':>8}{'반복도메인 주기(CV)':>22}{'↑bytes/flow':>12}")
    for src, p in prof.items():
        per = f"{p['top_interval_mean']}s({p['top_interval_cv']})" if p["top_interval_mean"] else "-"
        print(f"  {src:<15}{p['queries']:>6}{p['unique']:>6}{p['nxdomain_ratio']:>7}{p['txt_ratio']:>6}{p['avg_len']:>8}"
              f"{p['max_len']:>5}{p['avg_left_entropy']:>8}{p['max_q_15s']:>8}{per:>22}{str(p['bytes_out_per_flow']):>12}")
    print("\n 시나리오 신호:", json.dumps(sig, ensure_ascii=False))
    if "dnsmasq" in res:
        print("\n dnsmasq:", json.dumps(res["dnsmasq"], ensure_ascii=False))
    for k in ("current", "proposed"):
        c = res["rules"][k]
        print(f"\n 규칙[{k}] TP {c['TP']} FP {c['FP']} FN {c['FN']} TN {c['TN']}  정밀도 {c['precision']} "
              f"재현율 {c['recall']} FPR {c['fpr']}")
    print(" 보완 규칙 오탐 예:", res["rules"]["proposed_fp_examples"][:5])
    print(f"\n → {a.output}")


if __name__ == "__main__":
    main()

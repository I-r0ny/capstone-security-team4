#!/usr/bin/env python3
"""Guard 테스트 데이터 생성기  (testbed-data-guide.md 명세를 바탕으로 Claude 가 재구성)

  live      : 실트래픽 재생용 manifest.csv  +  dnsmasq 시나리오 도메인 설정(guard-lab-domains.conf)
  synthetic : 탐지기 입력 형식과 같은 합성 CSV (synthetic_dns_logs.csv, edge case 17행 포함)

정답(gt_reasons)은 탐지기를 돌려서 만들지 않고 '도메인을 만든 방식'으로 정한다.
같은 --seed 와 옵션이면 같은 데이터가 나온다.

예)
  python3 gen_testdata.py live -o out --duration 300 --seed 42
  python3 gen_testdata.py synthetic -o out --duration 3600 --seed 42 --start 2026-11-20T09:00:00
"""
import argparse
import base64
import csv
import datetime as dt
import hashlib
import ipaddress
import os
import random
import signal
import string
import sys

# ── 탐지기(dns_detector.py)와 반드시 같은 값으로 유지 ──────────────────────────
MAX_DOMAIN_LENGTH = 100
SUSPICIOUS_TLDS = ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "click", "test"]
# ───────────────────────────────────────────────────────────────────────────────

SERVER_IP = "192.168.56.10"
SINKHOLE_TLD = "192.0.2.66"   # 의심 TLD 전체 + C2
SINKHOLE_PIN = "192.0.2.67"   # 개별 고정(타이포·터널·경계)
KST = dt.timezone(dt.timedelta(hours=9))
LAB_NAMES = {"10": "sensor.guard.lab", "20": "admin.guard.lab", "21": "user21.guard.lab", "22": "user22.guard.lab",
             "23": "pc23.guard.lab", "24": "pc24.guard.lab", "25": "pc25.guard.lab", "26": "user26.guard.lab",
             "27": "user27.guard.lab"}  # dnsmasq-guard.conf 의 host-record 와 같게

ADMIN = "192.168.56.20"
USERS = ["192.168.56.21", "192.168.56.22", "192.168.56.26", "192.168.56.27"]
C2_HOST, DGA_HOST, TUNNEL_HOST = "192.168.56.23", "192.168.56.24", "192.168.56.25"

# (대표 도메인, 같이 불러오는 하위 리소스 도메인, 가중치)
SITES = [
    ("www.naver.com", ["ssl.pstatic.net", "lcs.naver.com"], 20),
    ("m.naver.com", ["ssl.pstatic.net"], 8),
    ("search.naver.com", ["ssl.pstatic.net"], 6),
    ("www.google.com", ["www.gstatic.com", "apis.google.com"], 12),
    ("www.youtube.com", ["i.ytimg.com", "www.gstatic.com"], 10),
    ("www.daum.net", ["t1.kakaocdn.net"], 6),
    ("accounts.kakao.com", ["t1.kakaocdn.net"], 3),
    ("www.coupang.com", ["image.coupangcdn.com"], 5),
    ("github.com", ["avatars.githubusercontent.com"], 4),
    ("www.office.com", ["outlook.live.com"], 4),
    ("download.windowsupdate.com", [], 3),
    ("www.apple.com", [], 2),
    ("gateway.icloud.com", [], 2),
    ("zoom.us", [], 2),
    ("www.hancom.com", [], 1),
    ("www.nate.com", [], 1),
    ("www.gov.kr", [], 1),
    ("www.hometax.go.kr", [], 1),
    ("lms.univ.ac.kr", [], 2),
    ("obank.kbstar.com", [], 1),
    ("www.shinhan.com", [], 1),
    ("www.11st.co.kr", [], 1),
    ("www.gmarket.co.kr", [], 1),
    ("www.melon.com", [], 1),
    ("www.netflix.com", ["ipv4-c001.1.nflxvideo.net"], 1),
    ("www.instagram.com", ["static.fbcdn.net"], 2),
    ("www.notion.so", [], 1),
    ("app.slack.com", [], 1),
    ("www.tistory.com", [], 2),
]
FP_TLD_DOMAINS = ["abc.xyz", "nic.xyz", "nic.top"]          # 정상인데 의심 TLD
TYPO_ASCII = ["appple.com", "gooogle.com", "naver-login.com", "kakao-secure.com", "micros0ft.com"]
TYPO_IDN = ["аррӏе.com", "nаver.com"]                        # 키릴 문자 동형이의(→ xn--)
PHISH_W1 = ["login", "secure", "account", "verify", "update", "wallet", "support", "auth"]
PHISH_W2 = ["verify", "check", "center", "service", "confirm", "portal"]
PHISH_TLDS = ["top", "xyz", "tk", "click", "zip", "ml"]
DGA_TLDS = ["com", "net", "org", "info", "biz"]
B32 = "abcdefghijklmnopqrstuvwxyz234567"

FIELDS_MANIFEST = ["seq", "t_offset", "src_ip", "query", "qtype", "scenario", "label", "gt_reasons"]
FIELDS_LOG = ["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "trans_id",
              "query_name", "query_type", "rcode", "answers", "ttl", "rtt", "uid",
              "gt_label", "gt_scenario", "gt_reasons", "gt_seq"]

GT = {  # 시나리오 → (label, 현재 규칙 명세상 기대 reasons)
    "benign_popular": ("benign", "NONE"),
    "benign_ptr": ("benign", "NONE"),
    "benign_fp_tld": ("benign", "SUSPICIOUS_TLD"),
    "root_ns_query": ("benign", "EMPTY_DOMAIN"),
    "susp_tld_random": ("malicious", "SUSPICIOUS_TLD"),
    "c2_beacon": ("malicious", "SUSPICIOUS_TLD"),
    "dns_tunnel": ("malicious", "LONG_DOMAIN"),
    "dns_tunnel_susp_tld": ("malicious", "LONG_DOMAIN|SUSPICIOUS_TLD"),
    "dga_nxdomain": ("malicious", "NONE"),
    "typosquat": ("malicious", "NONE"),
    "boundary_len100": ("rule_test", "NONE"),
    "boundary_len101": ("rule_test", "LONG_DOMAIN"),
    "boundary_label63": ("rule_test", "NONE"),
}


def tld_of(d):
    return d.rstrip(".").rsplit(".", 1)[-1].lower()


def rand_label(rng, n, alphabet=string.ascii_lowercase):
    return "".join(rng.choice(alphabet) for _ in range(n))


def b32_label(rng, n):
    raw = bytes(rng.getrandbits(8) for _ in range(n))           # 가짜 유출 데이터
    return base64.b32encode(raw).decode().lower().rstrip("=")[:n]


def poisson_times(rng, rate, duration, start=0.0):
    t, out = start, []
    if rate <= 0:
        return out
    while True:
        t += rng.expovariate(rate)
        if t >= duration:
            return out
        out.append(t)


def scaled(n_per_5min, duration, mult=1.0, minimum=1):
    return max(minimum, round(n_per_5min * duration / 300 * mult))


def generate_events(seed, duration, benign_rate):
    """시나리오 이벤트 목록: (t_offset, src_ip, query, qtype, scenario)"""
    rng = random.Random(seed)
    ev = []

    # benign_popular : 페이지 로드 1번 = 대표 도메인 + 하위 리소스 (사용자 4명 + 관리자 약간)
    weights = [w for _, _, w in SITES]
    avg_q = sum(w * (1 + len(s)) for _, s, w in SITES) / sum(weights)
    for t in poisson_times(rng, 1.0 * benign_rate / avg_q, duration):
        src = ADMIN if rng.random() < 0.1 else rng.choice(USERS)
        site, subs, _ = rng.choices(SITES, weights=weights)[0]
        for i, name in enumerate([site] + subs):
            tt = t if i == 0 else t + rng.uniform(0.05, 0.6)
            if tt < duration:
                qt = rng.choices(["A", "AAAA", "HTTPS"], weights=[80, 15, 5])[0]
                ev.append((tt, src, name, qt, "benign_popular"))

    for _ in range(scaled(2, duration, benign_rate)):
        o = rng.choice([10, 20, 21, 22, 23, 24, 25, 26, 27])
        ev.append((rng.uniform(0, duration), rng.choice(USERS), f"{o}.56.168.192.in-addr.arpa", "PTR",
                   "benign_ptr"))
    for _ in range(scaled(3, duration, benign_rate)):
        ev.append((rng.uniform(0, duration), rng.choice(USERS), rng.choice(FP_TLD_DOMAINS), "A", "benign_fp_tld"))
    for _ in range(scaled(1, duration, benign_rate)):
        ev.append((rng.uniform(0, duration), ADMIN, ".", "NS", "root_ns_query"))

    # 악성 시나리오 (benign_rate 와 무관)
    for _ in range(scaled(6, duration)):
        d = f"{rng.choice(PHISH_W1)}-{rng.choice(PHISH_W2)}-{rand_label(rng, 4, string.ascii_lowercase + string.digits)}.{rng.choice(PHISH_TLDS)}"
        ev.append((rng.uniform(0, duration), rng.choice(USERS), d, "A", "susp_tld_random"))

    c2 = "9f3a" + "".join(rng.choice("0123456789abcdef") for _ in range(8)) + ".c2.test"
    t = rng.uniform(0, 5)
    while t < duration:
        ev.append((t, C2_HOST, c2, "A", "c2_beacon"))
        t += 15 + rng.uniform(-0.5, 0.5)

    def tunnel_name(suffix):
        if rng.random() < 0.5:
            labels = [b32_label(rng, rng.randint(44, 63)) for _ in range(2)]
        else:
            labels = [b32_label(rng, rng.randint(40, 63)) for _ in range(3)]
        name = ".".join(labels) + suffix
        assert len(name) > MAX_DOMAIN_LENGTH and len(name) <= 253
        return name

    for t in poisson_times(rng, 1 / 60, duration, start=rng.uniform(0, 20)):  # 세션마다 5건
        for k in range(5):
            tt = t + k * rng.uniform(0.2, 0.6)
            if tt < duration:
                ev.append((tt, TUNNEL_HOST, tunnel_name(".t.lab.example"), rng.choice(["TXT"] * 7 + ["A"] * 3),
                           "dns_tunnel"))
    for _ in range(scaled(2, duration)):  # 세션당 4건
        t = rng.uniform(0, max(1, duration - 5))
        for k in range(4):
            ev.append((t + k * rng.uniform(0.2, 0.6), TUNNEL_HOST, tunnel_name(".x.exfil.xyz"), "TXT",
                       "dns_tunnel_susp_tld"))

    dga = set()
    for b in range(scaled(1, duration)):  # 15초 동안 30건, NXDOMAIN
        t0 = rng.uniform(b * 300, min(duration, (b + 1) * 300) - 15) if duration >= 30 else 0
        for tt in sorted(rng.uniform(t0, t0 + 15) for _ in range(30)):
            while True:
                d = rand_label(rng, rng.randint(8, 14)) + "." + rng.choice(DGA_TLDS)
                if d not in dga:
                    dga.add(d)
                    break
            ev.append((tt, DGA_HOST, d, "A", "dga_nxdomain"))

    typos = TYPO_ASCII + [d.encode("idna").decode() for d in TYPO_IDN]
    for _ in range(scaled(5, duration)):
        ev.append((rng.uniform(0, duration), rng.choice(USERS), rng.choice(typos), "A", "typosquat"))

    # 경계값 (실행마다 1번씩)
    sfx = ".bnd.lab.example"
    l63 = rand_label(rng, 63)
    ev.append((rng.uniform(0, duration), ADMIN, l63 + "." + rand_label(rng, 100 - 63 - 1 - len(sfx)) + sfx,
               "A", "boundary_len100"))
    ev.append((rng.uniform(0, duration), ADMIN, l63 + "." + rand_label(rng, 101 - 63 - 1 - len(sfx)) + sfx,
               "A", "boundary_len101"))
    ev.append((rng.uniform(0, duration), ADMIN, rand_label(rng, 63) + sfx, "A", "boundary_label63"))

    ev = [e for e in ev if 0 <= e[0] < duration]
    ev.sort(key=lambda e: e[0])
    meta = {"c2": c2, "dga": sorted(dga), "typos": typos}
    check_construction(ev)
    return ev, meta


def check_construction(ev):
    """생성 방식이 명세(정답)와 어긋나지 않는지 스스로 점검 (탐지기 사용 안 함)."""
    sus = set(SUSPICIOUS_TLDS)
    for t, src, q, qt, sc in ev:
        n = q.rstrip(".")
        if sc == "boundary_len100":
            assert len(n) == 100, n
        elif sc == "boundary_len101":
            assert len(n) == 101, n
        elif sc == "boundary_label63":
            assert max(map(len, n.split("."))) == 63 and len(n) <= MAX_DOMAIN_LENGTH
        elif sc in ("susp_tld_random", "benign_fp_tld", "c2_beacon", "dns_tunnel_susp_tld"):
            assert tld_of(n) in sus, n
        elif sc in ("dga_nxdomain", "typosquat", "benign_popular", "benign_ptr", "dns_tunnel"):
            assert tld_of(n) not in sus, n
        if sc not in ("dns_tunnel", "dns_tunnel_susp_tld", "boundary_len101"):
            assert len(n) <= MAX_DOMAIN_LENGTH, n
        assert all(0 < len(l) <= 63 for l in n.split(".")) or n == "", n


def write_manifest(ev, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(FIELDS_MANIFEST)
        for i, (t, src, q, qt, sc) in enumerate(ev, 1):
            lab, gr = GT[sc]
            w.writerow([i, f"{t:.3f}", src, q, qt, sc, lab, gr])


def write_dnsmasq_conf(meta, path, args):
    lines = [f"# gen_testdata.py live --duration {args.duration} --seed {args.seed} --benign-rate {args.benign_rate}",
             "# 시나리오 도메인 개별 고정 → 외부 업스트림으로 절대 나가지 않음", "",
             "# c2_beacon (.test 는 local=/test/ 라 나머지 이름은 NXDOMAIN)",
             f"address=/{meta['c2']}/{SINKHOLE_TLD}", "",
             "# dns_tunnel / 경계값 (lab.example 하위 전체)",
             f"address=/t.lab.example/{SINKHOLE_PIN}", f"address=/bnd.lab.example/{SINKHOLE_PIN}", "",
             "# typosquat"]
    for d in meta["typos"]:  # local= 가 없으면 AAAA·TXT 질의는 업스트림으로 나간다
        lines += [f"address=/{d}/{SINKHOLE_PIN}", f"local=/{d}/"]
    lines += ["", f"# dga_nxdomain ({len(meta['dga'])}개) → NXDOMAIN"]
    lines += [f"address=/{d}/" for d in meta["dga"]]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


# ── synthetic ─────────────────────────────────────────────────────────────────
def fake_ip(name):
    h = int(hashlib.sha256(name.encode()).hexdigest(), 16)
    return str(ipaddress.IPv4Address("203.0.113.0") + 1 + h % 254)


def synth_response(q, qt, sc):
    """dnsmasq + 가짜 업스트림이 실제로 돌려주는 응답과 같은 모양으로."""
    if sc == "dga_nxdomain":
        return "NXDOMAIN", "", ""
    if sc == "root_ns_query":
        return "NOERROR", "|".join(f"{c}.root-servers.net" for c in "abcdefghijklm"), "518400"
    if sc == "benign_ptr":
        return "NOERROR", LAB_NAMES.get(q.split(".")[0], ""), "60"
    if qt != "A":
        return "NOERROR", "", ""
    if sc in ("susp_tld_random", "benign_fp_tld", "c2_beacon", "dns_tunnel_susp_tld"):
        return "NOERROR", SINKHOLE_TLD, "60"
    if sc in ("dns_tunnel", "typosquat") or sc.startswith("boundary"):
        return "NOERROR", SINKHOLE_PIN, "60"
    return "NOERROR", fake_ip(q), "300"


EDGE_CASES = [  # (query_name 원문, 기대 reasons, 설명)
    ("  www.naver.com  ", "NONE", "앞뒤 공백"),
    ("WWW.NAVER.COM", "NONE", "대문자"),
    ("www.naver.com.", "NONE", "끝점(FQDN)"),
    ("LOGIN-VERIFY.TOP.", "SUSPICIOUS_TLD", "대문자+끝점+의심 TLD"),
    (" abc.XYZ ", "SUSPICIOUS_TLD", "공백+대문자 TLD"),
    ("x" * 64 + ".lab.example", "NONE", "라벨 64자(DNS 규격 위반, 길이 규칙만 적용)"),
    ("", "EMPTY_DOMAIN", "빈 값"),
    ("   ", "EMPTY_DOMAIN", "공백만"),
    (".", "EMPTY_DOMAIN", "루트 표기"),
    ('=HYPERLINK("http://evil.top","x")', "NONE", "CSV 수식 주입 문자열(마지막 라벨은 top\",\"x\"))"),
    ("+cmd|' /C calc'!A0", "NONE", "CSV 수식 주입(DDE)"),
    ("@SUM(1+1)*cmd|' /C calc'!A0", "NONE", "CSV 수식 주입(@)"),
    ("-2+3.xyz", "SUSPICIOUS_TLD", "수식 문자로 시작 + 의심 TLD"),
    (("a" * 63 + "." + "b" * 20 + ".bnd.lab.example").upper() + ".", "NONE", "정규화 후 정확히 100자"),
    ("a" * 63 + "." + "b" * 21 + ".bnd.lab.example", "LONG_DOMAIN", "101자"),
    ("аррӏе.com", "NONE", "유니코드 원문 도메인(퓨니코드 아님)"),
    ("login.xyz.com", "NONE", "의심 TLD 가 중간 라벨에만"),
]


def write_synthetic(ev, path, start):
    rng = random.Random(7)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(FIELDS_LOG)
        for i, (t, src, q, qt, sc) in enumerate(ev, 1):
            lab, gr = GT[sc]
            rc, ans, ttl = synth_response(q, qt, sc)
            ts = (start + dt.timedelta(seconds=t)).isoformat(timespec="milliseconds")
            qn = "" if q == "." else q
            w.writerow([ts, src, rng.randint(32768, 60999), SERVER_IP, 53, "udp", rng.randint(0, 65535),
                        qn, qt, rc, ans, ttl, f"{rng.uniform(0.0002, 0.004):.6f}", "", lab, sc, gr, i])
        base = start + dt.timedelta(seconds=(ev[-1][0] if ev else 0) + 1)
        for j, (q, gr, note) in enumerate(EDGE_CASES, 1):
            ts = (base + dt.timedelta(milliseconds=10 * j)).isoformat(timespec="milliseconds")
            w.writerow([ts, ADMIN, 40000 + j, SERVER_IP, 53, "udp", j, q, "A", "NOERROR", "", "", "", "",
                        "rule_test", "edge_case", gr, f"E{j}"])
    return len(ev), len(EDGE_CASES)


def summarize(ev):
    from collections import Counter
    c = Counter(e[4] for e in ev)
    width = max(map(len, c))
    for sc in GT:
        if c.get(sc):
            print(f"  {sc:<{width}}  {c[sc]:>6}  ({GT[sc][0]}, 기대 {GT[sc][1]})")
    print(f"  {'합계':<{width - 1}}  {len(ev):>6}")


def main():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # | head 로 잘라 봐도 traceback 없이
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["live", "synthetic"])
    ap.add_argument("-o", "--out", default="out")
    ap.add_argument("--duration", type=int, default=300, help="시나리오 길이(초)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--benign-rate", type=float, default=1.0, help="정상 트래픽 배수")
    ap.add_argument("--start", default=None, help="synthetic 시작 시각 (KST, 예: 2026-11-20T09:00:00)")
    a = ap.parse_args()
    if a.duration < 30:
        sys.exit("--duration 은 30초 이상")
    os.makedirs(a.out, exist_ok=True)
    ev, meta = generate_events(a.seed, a.duration, a.benign_rate)
    if a.mode == "live":
        write_manifest(ev, os.path.join(a.out, "manifest.csv"))
        write_dnsmasq_conf(meta, os.path.join(a.out, "guard-lab-domains.conf"), a)
        print(f"[live] {a.out}/manifest.csv ({len(ev)}건, {a.duration}초) + {a.out}/guard-lab-domains.conf")
    else:
        start = dt.datetime.fromisoformat(a.start) if a.start else dt.datetime(2026, 11, 20, 9, 0, 0)
        if start.tzinfo is None:
            start = start.replace(tzinfo=KST)
        n, m = write_synthetic(ev, os.path.join(a.out, "synthetic_dns_logs.csv"), start)
        print(f"[synthetic] {a.out}/synthetic_dns_logs.csv ({n}행 + edge case {m}행)")
    summarize(ev)


if __name__ == "__main__":
    main()

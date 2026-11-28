#!/usr/bin/env python3
"""VirtualBox NAT DNS(10.0.2.3) 뒤의 '인터넷'을 흉내내는 가짜 업스트림 DNS (Claude 샌드박스 전용).

샌드박스는 외부 DNS 가 막혀 있어서, sensor 의 dnsmasq 가 정상 도메인을 물어볼 곳을 이걸로 대신한다.
 - BENIGN_ZONES 안의 이름  → 문서용 주소(203.0.113.0/24, 2001:db8::/32)로 응답, 일부는 CNAME 경유
 - 루트(.) NS              → a~m.root-servers.net
 - 그 밖의 이름            → NXDOMAIN
받은 질의는 전부 --log 파일에 남긴다 → "실험용 악성 도메인은 외부로 나가지 않는다" 검증에 사용.
"""
import argparse
import hashlib
import ipaddress
import threading
import time

from dnslib import AAAA, A, CNAME, NS, QTYPE, RCODE, RR
from dnslib.server import BaseResolver, DNSLogger, DNSServer

BENIGN_ZONES = [
    "naver.com", "naver.net", "pstatic.net", "nheos.com", "daum.net", "kakao.com", "kakaocdn.net",
    "google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com", "coupang.com",
    "coupangcdn.com", "tistory.com", "github.com", "githubusercontent.com", "microsoft.com",
    "windowsupdate.com", "office.com", "live.com", "apple.com", "icloud.com", "zoom.us",
    "hancom.com", "nate.com", "ubuntu.com", "snapcraft.io", "cloudflare.com", "gov.kr", "go.kr",
    "ac.kr", "kbstar.com", "shinhan.com", "wooribank.com", "11st.co.kr", "gmarket.co.kr",
    "baemin.com", "toss.im", "melon.com", "netflix.com", "nflxvideo.net", "instagram.com",
    "facebook.com", "fbcdn.net", "whatsapp.net", "linkedin.com", "notion.so", "slack.com",
]
CNAMES = {  # 실제 서비스처럼 CNAME 체인이 있는 이름 몇 개
    "www.naver.com": "www.naver.com.nheos.com",
    "m.naver.com": "m.naver.com.nheos.com",
    "www.daum.net": "www.daum.net.edgekey.daum.net",
    "www.coupang.com": "www.coupang.com.akamaized.coupangcdn.com",
}
ROOT_NS = [f"{c}.root-servers.net." for c in "abcdefghijklm"]


def in_zone(name: str) -> bool:
    return any(name == z or name.endswith("." + z) for z in BENIGN_ZONES)


def addr4(name: str) -> str:
    h = int(hashlib.sha256(name.encode()).hexdigest(), 16)
    return str(ipaddress.IPv4Address("203.0.113.0") + 1 + h % 254)


def addr6(name: str) -> str:
    h = int(hashlib.sha256(name.encode()).hexdigest(), 16)
    return str(ipaddress.IPv6Address("2001:db8::") + (h % (1 << 32)))


class FakeInternet(BaseResolver):
    def __init__(self, logpath):
        self.lock = threading.Lock()
        self.log = open(logpath, "a", buffering=1, encoding="utf-8")

    def resolve(self, request, handler):
        reply = request.reply()
        q = request.q
        qname = str(q.qname).rstrip(".").lower()
        qtype = QTYPE.get(q.qtype, str(q.qtype))
        if qname == "":
            if q.qtype == QTYPE.NS:
                for ns in ROOT_NS:
                    reply.add_answer(RR(".", QTYPE.NS, rdata=NS(ns), ttl=518400))
        elif in_zone(qname):
            target = qname
            if qname in CNAMES:
                target = CNAMES[qname]
                reply.add_answer(RR(q.qname, QTYPE.CNAME, rdata=CNAME(target + "."), ttl=300))
            if q.qtype == QTYPE.A:
                reply.add_answer(RR(target + ".", QTYPE.A, rdata=A(addr4(target)), ttl=300))
            elif q.qtype == QTYPE.AAAA:
                reply.add_answer(RR(target + ".", QTYPE.AAAA, rdata=AAAA(addr6(target)), ttl=300))
            # 그 밖의 타입(HTTPS, TXT 등)은 NODATA (NOERROR, 응답 없음)
        else:
            reply.header.rcode = RCODE.NXDOMAIN
        with self.lock:
            self.log.write(f"{time.time():.6f}\t{handler.client_address[0]}\t{qname or '.'}\t{qtype}\t"
                           f"{RCODE.get(reply.header.rcode)}\n")
        return reply


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", default="10.0.2.3")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--log", default="/var/log/fake-upstream.log")
    a = ap.parse_args()
    resolver = FakeInternet(a.log)
    quiet = DNSLogger(log="-request,-reply,-truncated,-error,-recv,-send,-data", prefix=False)
    servers = [DNSServer(resolver, address=a.address, port=a.port, logger=quiet),
               DNSServer(resolver, address=a.address, port=a.port, tcp=True, logger=quiet)]
    for s in servers:
        s.start_thread()
    print(f"fake upstream listening on {a.address}:{a.port}", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()

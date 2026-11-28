#!/usr/bin/env python3
"""client OS 의 백그라운드 DNS 조회(연결 확인·NTP·snap 등)를 흉내낸다 → 'unlabeled' 정상 소음.

가이드 3절의 'nameservers: [192.168.56.10] (선택)' 을 켠 상태와 같은 효과.
출발지는 기본 주소(.20), 10~50초 간격. 보낸 건수는 --log 에 남겨 건수 3중 확인에 더한다.
"""
import argparse
import random
import subprocess
import time

NAMES = [("connectivity-check.ubuntu.com", "A"), ("connectivity-check.ubuntu.com", "AAAA"),
         ("ntp.ubuntu.com", "A"), ("api.snapcraft.io", "A"), ("motd.ubuntu.com", "A"),
         ("changelogs.ubuntu.com", "A"), ("security.ubuntu.com", "A"), ("archive.ubuntu.com", "AAAA")]

ap = argparse.ArgumentParser()
ap.add_argument("--server", default="192.168.56.10")
ap.add_argument("--duration", type=float, required=True)
ap.add_argument("--seed", type=int, default=7)
ap.add_argument("--log", required=True)
a = ap.parse_args()
rng = random.Random(a.seed)
end = time.time() + a.duration
with open(a.log, "w", buffering=1) as f:
    while True:
        time.sleep(rng.uniform(10, 50))
        if time.time() >= end:
            break
        name, qt = rng.choice(NAMES)
        subprocess.run(["dig", f"@{a.server}", name, qt, "+tries=1", "+time=2", "+short"], capture_output=True)
        f.write(f"{time.time():.6f}\t{name}\t{qt}\n")

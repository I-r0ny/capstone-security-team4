#!/bin/bash
# Run A — 가이드 4절 '실트래픽 데이터 1회 수집' 그대로 (live --duration 300 --seed 42)
#   · dnsmasq 는 가이드 원래 설정(local= 없음)  · Zeek 실시간 캡처: -C -i enp0s8 -f "port 53" JSON
#   · 체크섬 실험용으로 같은 시간에 tcpdump pcap 도 남김
set -u
cd /home/claude/guard
RUN=runs/A-$(date +%Y%m%d-%H%M)-300s
mkdir -p $RUN/config
cp testbed/dnsmasq-guard.asis.conf /etc/dnsmasq.d/guard.conf
grep -v '^local=' testbed/out/guard-lab-domains.conf > /etc/dnsmasq.d/guard-lab-domains.conf
cp /etc/dnsmasq.d/*.conf testbed/out/manifest.csv $RUN/config/
testbed/lab/labctl.sh dnsmasq-test
# [sensor] DNS 캐시/로그 초기화 → Zeek 시작
testbed/lab/labctl.sh dnsmasq-restart
truncate -s0 /var/log/dnsmasq-guard.log; : > /var/log/fake-upstream.log
ip netns exec guard-sensor tcpdump -i enp0s8 -w $RUN/capture.pcap -U port 53 2> $RUN/tcpdump.err &
TCPD=$!
(cd $RUN && exec ip netns exec guard-sensor /opt/zeek/bin/zeek -C -i enp0s8 -f "port 53" LogAscii::use_json=T \
    > zeek.stdout 2> zeek.stderr) &
ZEEK=$!
sleep 8   # Zeek 스크립트 로딩·캡처 시작 대기
# [client] 시나리오 재생 (--speed 1)
ip netns exec guard-client python3 testbed/run_queries.py --manifest testbed/out/manifest.csv \
   --server 192.168.56.10 --speed 1 --log $RUN/sent.csv > $RUN/run_queries.out 2>&1
# [sensor] client 가 끝나고 10초 뒤 Zeek 를 Ctrl+C
sleep 10
pkill -INT -f "zeek -C -i enp0s8"; kill -INT $TCPD
wait $ZEEK 2>/dev/null; sleep 1
cp /var/log/dnsmasq-guard.log $RUN/dnsmasq-guard.log
cp /var/log/fake-upstream.log $RUN/fake-upstream.log
echo "RUN_DONE $RUN"

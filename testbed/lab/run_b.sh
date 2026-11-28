#!/bin/bash
# Run B — 가이드 5절 표 '오탐률 측정' (live --duration 1800 --benign-rate 3)
#   · OS 백그라운드 조회(unlabeled 소음) 켬  · 누출 수정한 dnsmasq 설정
#   · 캡처는 tcpdump(pcap) → 끝난 뒤 Zeek 오프라인 분석(zeek -C -r)
set -u
cd /home/claude/guard
RUN=runs/B-$(date +%Y%m%d-%H%M)-1800s
mkdir -p $RUN/config
cp testbed/dnsmasq-guard.conf /etc/dnsmasq.d/guard.conf
cp testbed/out-1800/guard-lab-domains.conf /etc/dnsmasq.d/
cp /etc/dnsmasq.d/*.conf testbed/out-1800/manifest.csv $RUN/config/
testbed/lab/labctl.sh dnsmasq-test
testbed/lab/labctl.sh dnsmasq-restart
truncate -s0 /var/log/dnsmasq-guard.log; : > /var/log/fake-upstream.log
ip netns exec guard-sensor tcpdump -i enp0s8 -w $RUN/capture.pcap -U port 53 2> $RUN/tcpdump.err &
TCPD=$!
sleep 1
date +%s.%N > $RUN/start_epoch
ip netns exec guard-client python3 testbed/lab/os_noise.py --duration 1805 --log $RUN/os_noise.log &
NOISE=$!
ip netns exec guard-client python3 testbed/run_queries.py --manifest testbed/out-1800/manifest.csv \
   --server 192.168.56.10 --speed 1 --log $RUN/sent.csv > $RUN/run_queries.out 2>&1
wait $NOISE
sleep 10
kill -INT $TCPD; sleep 1
cp /var/log/dnsmasq-guard.log $RUN/dnsmasq-guard.log
cp /var/log/fake-upstream.log $RUN/fake-upstream.log
echo "RUN_DONE $RUN"

#!/bin/bash
# 수집이 끝난 실행 폴더 하나를 가이드 4절 후반부대로 처리: 변환 → 탐지 → 평가 → 패턴 분석 → 건수 3중 확인
#   postprocess.sh runs/A-...   (Zeek 실시간 캡처 결과 dns.log 사용)
#   postprocess.sh runs/B-... --offline   (pcap 을 zeek -C -r 로 먼저 분석)
set -u
cd /home/claude/guard
RUN=$1; MODE=${2:-}
MAN=$RUN/config/manifest.csv
if [ "$MODE" = "--offline" ]; then
  (cd $RUN && /opt/zeek/bin/zeek -C -r capture.pcap LogAscii::use_json=T > zeek.stdout 2> zeek.stderr)
fi
python3 testbed/zeek_to_csv.py $RUN/dns.log -o $RUN/dns_logs.csv --manifest $MAN --server-ip 192.168.56.10 \
   > $RUN/zeek_to_csv.txt 2>&1
python3 dns_detector.py --input $RUN/dns_logs.csv --output $RUN/dns_alerts.csv > $RUN/detector_alerts.txt 2> $RUN/detector.err
python3 testbed/evaluate.py $RUN/dns_alerts.csv > $RUN/eval.txt; echo "evaluate exit=$?" >> $RUN/eval.txt
python3 testbed/analyze_traffic.py --alerts $RUN/dns_alerts.csv --conn $RUN/conn.log --dnsmasq-log $RUN/dnsmasq-guard.log \
   --manifest $MAN -o $RUN/analysis.json > $RUN/analysis.txt 2>&1
SENT=$(grep -oE '전송 [0-9]+건 완료' $RUN/run_queries.out | grep -oE '[0-9]+')
NOISE=$( [ -f $RUN/os_noise.log ] && wc -l < $RUN/os_noise.log || echo 0)
DM=$(grep -c 'query\[' $RUN/dnsmasq-guard.log)
ZK=$(grep -c . $RUN/dns.log)
CSV=$(($(wc -l < $RUN/dns_logs.csv) - 1))
{
  echo "run_queries 전송      : $SENT"
  echo "OS 소음 전송(os_noise): $NOISE"
  echo "dnsmasq query[ 건수   : $DM"
  echo "Zeek dns.log 행       : $ZK"
  echo "zeek_to_csv 변환 행   : $CSV"
  if [ "$((SENT + NOISE))" = "$DM" ] && [ "$DM" = "$CSV" ]; then echo "→ 일치 (전송+소음 = dnsmasq = 변환)"; else echo "→ 불일치"; fi
} | tee $RUN/counts.txt

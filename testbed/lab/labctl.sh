#!/bin/bash
# 샌드박스 테스트베드 제어 (VirtualBox VM 의 systemctl 대역)
#   labctl.sh upstream            : vbox-nat 에 가짜 인터넷 DNS(10.0.2.3) 기동
#   labctl.sh dnsmasq-test        : sudo dnsmasq --test
#   labctl.sh dnsmasq-restart     : sudo systemctl restart dnsmasq
#   labctl.sh status              : 53번 포트 확인 (sudo ss -lunp | grep ':53 ')
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DM_ARGS=(--conf-file=/dev/null "--conf-dir=/etc/dnsmasq.d/,*.conf" --pid-file=/run/dnsmasq-guard.pid)

case "${1:-}" in
  upstream)
    pkill -f fake_upstream.py 2>/dev/null; sleep 0.3
    setsid nohup ip netns exec vbox-nat python3 "$HERE/fake_upstream.py" --log /var/log/fake-upstream.log \
      > /var/log/fake-upstream.out 2>&1 < /dev/null &
    sleep 1; cat /var/log/fake-upstream.out ;;
  dnsmasq-test)
    ip netns exec guard-sensor dnsmasq "${DM_ARGS[@]}" --test ;;
  dnsmasq-restart)
    [ -f /run/dnsmasq-guard.pid ] && kill "$(cat /run/dnsmasq-guard.pid)" 2>/dev/null; sleep 0.5
    ip netns exec guard-sensor dnsmasq "${DM_ARGS[@]}" && sleep 0.3 && echo "dnsmasq restarted (pid $(cat /run/dnsmasq-guard.pid))" ;;
  status)
    echo "[guard-sensor]"; ip netns exec guard-sensor ss -lunp | grep ':53 '
    echo "[vbox-nat]";     ip netns exec vbox-nat ss -lunp | grep ':53 ' ;;
  *) echo "usage: $0 upstream|dnsmasq-test|dnsmasq-restart|status"; exit 1 ;;
esac

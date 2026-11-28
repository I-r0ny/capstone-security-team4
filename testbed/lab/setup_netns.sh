#!/bin/bash
# VirtualBox Host-only 테스트베드를 Linux 네트워크 네임스페이스로 재현 (Claude 실험용)
#
#  [host]  vboxnet0 (bridge) 192.168.56.1/24  = VirtualBox Host-only 어댑터, DHCP 없음
#   ├─ guard-sensor  enp0s8 192.168.56.10/24  (NIC2 Host-only)
#   │                enp0s3 10.0.2.15/24      (NIC1 NAT → vbox-nat 10.0.2.2 / DNS 10.0.2.3)
#   └─ guard-client  enp0s8 192.168.56.20~27  (NIC2 Host-only, NIC1 은 '케이블 해제' 상태라 없음)
#  vbox-nat : VirtualBox NAT 엔진 + 외부 인터넷 DNS 를 흉내내는 네임스페이스 (fake_upstream.py)
#
# 사용: sudo ./setup_netns.sh up | down | status
set -euo pipefail

up() {
  ip link add vboxnet0 type bridge
  ip addr add 192.168.56.1/24 dev vboxnet0
  ip link set vboxnet0 up

  ip netns add guard-sensor
  ip netns add guard-client
  ip netns add vbox-nat

  # NIC2: Host-only (VM 쪽 이름을 VirtualBox 와 같은 enp0s8 로)
  ip link add hs-sensor type veth peer name enp0s8 netns guard-sensor
  ip link set hs-sensor master vboxnet0 up
  ip link add hs-client type veth peer name enp0s8 netns guard-client
  ip link set hs-client master vboxnet0 up

  ip -n guard-sensor link set lo up
  ip -n guard-sensor addr add 192.168.56.10/24 dev enp0s8
  ip -n guard-sensor link set enp0s8 up

  ip -n guard-client link set lo up
  for i in $(seq 20 27); do ip -n guard-client addr add 192.168.56.$i/24 dev enp0s8; done
  ip -n guard-client link set enp0s8 up

  # NIC1: sensor 만 NAT 연결 (정상 도메인 업스트림)
  ip link add enp0s3 netns guard-sensor type veth peer name nat-sensor netns vbox-nat
  ip -n guard-sensor addr add 10.0.2.15/24 dev enp0s3
  ip -n guard-sensor link set enp0s3 up
  ip -n guard-sensor route add default via 10.0.2.2
  ip -n vbox-nat link set lo up
  ip -n vbox-nat addr add 10.0.2.2/24 dev nat-sensor
  ip -n vbox-nat addr add 10.0.2.3/24 dev nat-sensor
  ip -n vbox-nat link set nat-sensor up
  status
}

down() {
  for ns in guard-sensor guard-client vbox-nat; do ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null || true; done
  sleep 0.5
  for ns in guard-sensor guard-client vbox-nat; do ip netns del $ns 2>/dev/null || true; done
  ip link del vboxnet0 2>/dev/null || true
}

status() {
  echo "== host";         ip -br a show vboxnet0
  echo "== guard-sensor"; ip -n guard-sensor -br a
  echo "== guard-client"; ip -n guard-client -br a
  echo "== vbox-nat";     ip -n vbox-nat -br a
}

case "${1:-}" in up) up;; down) down;; status) status;; *) echo "usage: $0 up|down|status"; exit 1;; esac

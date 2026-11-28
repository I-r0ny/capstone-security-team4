# Guard 테스트베드 자체 테스트 결과 (2026-11-27)

DNS 쿼리 로그(dnsmasq)와 트래픽 로그(Zeek `dns.log`·`conn.log`)를 직접 수집·분석한 기록이다.


## 1. 요약

| 항목 | 결과 |
|---|---|
| 수집 건수 3중 확인 (5분, 가이드 4절 그대로) | 전송 382 = dnsmasq `query[` 382 = Zeek 382 = 변환 382 · 누락 0 · NO_RESPONSE 0 · Zeek 수신 764패킷 드롭 0 |
| 수집 건수 (30분, `--benign-rate 3`, OS 소음 켬) | 전송 6,038 + 소음 66 = dnsmasq 6,104 = Zeek 6,104 = 변환 6,104 · 정답 매칭 6,038/6,038 |
| 규칙 일치 검사 `[1]` | 모든 실행 불일치 0 (재구성 탐지기 기준) |
| 현재 규칙 (30분, 쿼리 단위) | 탐지율 **61.0%** (329/539) · 오탐률 **1.31%** (72/5,496) · 정밀도 82.0% |
| 시나리오별 판정 | 가이드 6절 '현재 규칙에서' 열과 완전히 같음 — 오탐: benign_fp_tld 54, root_ns_query 18 / 미탐: dga_nxdomain 180, typosquat 30 |
| **업스트림 누출** | 가이드 설명대로 만든 dnsmasq 설정에서 **터널링 TXT 질의 8/8건이 업스트림으로 forward** → `local=` 추가 후 30분 동안 0건 |
| 체크섬 오프로딩 (가이드 7절) | 같은 pcap 을 `-C` 없이 분석하면 dns.log **0행** (conn.log 382, weird `bad_UDP_checksum`) / `-C` 면 382행 |
| 루트 질의 (가이드 6절) | Zeek 는 `.` NS 질의를 `query: ""` 로 기록 → EMPTY_DOMAIN 오탐 재현 |
| 데이터 신호 | C2 간격 평균 14.99초(14.50~15.50) · DGA 6회 × 30건, 회당 ≤14.9초, 전부 NXDOMAIN · 터널 104~199자, 라벨 40~63자, 엔트로피 4.50bit(정상 0.81) |
| 성능 | 합성 24시간 290,786행을 탐지기가 3.7초에 처리 (78,816행/초) |

## 2. 환경 — VirtualBox ↔ 샌드박스

| 가이드 (VirtualBox) | 샌드박스 재현 |
|---|---|
| Host-only `192.168.56.1/24`, DHCP 끔 | 브리지 `vboxnet0` 192.168.56.1/24 |
| guard-sensor: NIC1 NAT, NIC2 `enp0s8` .10 | netns `guard-sensor`: `enp0s3` 10.0.2.15 (NAT), `enp0s8` 192.168.56.10 |
| guard-client: NIC2 `enp0s8` .20~.27, NAT 케이블 해제 | netns `guard-client`: `enp0s8` .20~.27, NAT 없음 (외부 ping 불가 확인) |
| NAT DNS 10.0.2.3 → 실제 인터넷 | netns `vbox-nat` 의 가짜 업스트림(dnslib) — 정상 도메인을 203.0.113.0/24 로 응답, 받은 질의 전부 기록 |
| dnsmasq + Zeek 8.0 (OBS 패키지) | dnsmasq 2.91 (Ubuntu 24.04 패키지) + Zeek **8.0.11 소스 빌드** (OBS 저장소 접근 차단) |
| OS 백그라운드 조회 (선택) | `os_noise.py` — .20 에서 10~50초 간격 ubuntu.com·snapcraft.io 조회 |

## 3. 실행

| 실행 | 명령 요지 | 캡처 | dnsmasq 설정 |
|---|---|---|---|
| A 실트래픽 5분 | `live --duration 300 --seed 42` → `run_queries.py --speed 1` | Zeek 실시간 `-C -i enp0s8 -f "port 53"` JSON + tcpdump | 가이드 원본 (local= 없음) |
| B 실트래픽 30분 | `live --duration 1800 --benign-rate 3 --seed 42` + OS 소음 | tcpdump → `zeek -C -r` | 누출 보완 (`local=` 추가) |
| S300 합성 5분 | `synthetic --duration 300 --seed 42` | — | — |
| S24h 합성 24시간 | `synthetic --duration 86400 --benign-rate 3 --seed 42` | — | — |
| 사전 점검 | A 의 manifest 를 `--speed 10` 으로 재생 | tcpdump | 가이드 원본 — 여기서 누출을 처음 발견 |

재생 지연: 예정 시각 대비 p99 2ms 이하. 같은 seed 라서 A 와 S300 의 탐지 결과(TP 54 · FP 4 · FN 35 · TN 286)가 정확히 같다 — 실트래픽 경로가 데이터를 바꾸지 않는다는 확인.

## 4. 발견 사항과 조치

### 4.1 (중요) `address=` 만으로는 A 가 아닌 질의가 밖으로 나간다
- 현상: `address=/xyz/192.0.2.66` 은 A 질의만 로컬로 답하고 **TXT·AAAA·HTTPS 는 업스트림으로 forward** 한다. 사전 점검·A 실행 모두 `*.x.exfil.xyz` TXT 8건이 `forwarded … to 10.0.2.3` 로 기록됐고 업스트림이 8건을 모두 받았다. 개별 고정한 타이포 도메인(`address=/appple.com/192.0.2.67`)도 AAAA·HTTPS 는 같은 이유로 샌다.
- VirtualBox 에서는 NAT 가 실제 인터넷이므로 실험용 이름이 실제 `.xyz` 권한 서버까지 간다 → 안전 원칙 위반.
- 조치: 싱크홀하는 TLD·도메인마다 `local=/xyz/` 처럼 `local=` 을 같이 둔다 (`dnsmasq-guard.conf` 9줄, `gen_testdata.py` 가 만드는 타이포 도메인에도 추가). B 실행 30분 동안 시나리오 도메인 forward 0건.
- 점검: 4절 수집 뒤 `grep forwarded /var/log/dnsmasq-guard.log | grep -E '\.(xyz|top|tk|ml|ga|cf|gq|zip|click|test|example) '` 결과가 비어 있어야 한다.

### 4.2 터널링 TXT 응답이 실제와 다르다
- `t.lab.example` TXT → NXDOMAIN (`local=/example/`), `exfil.xyz` TXT → NODATA. 실제 터널은 NOERROR + TXT 데이터.
- 영향: .25(터널) 의 NXDOMAIN 비율이 50.9% 로 나와 NXDOMAIN 기반 규칙(DGA)에 터널 쿼리가 섞인다 (보완 규칙 시뮬레이션에서 NXDOMAIN_BURST 8건이 터널 쿼리).
- 제안(선택): sensor 에 랩 전용 가짜 권한 서버(예: 127.0.0.1#5353, TXT 로 base32 문자열 응답)를 두고 `server=/t.lab.example/127.0.0.1#5353`. 트래픽은 sensor 밖으로 나가지 않는다.

### 4.3 가이드 내용 확인
- `-C` 필수: veth 도 VirtualBox 와 같은 체크섬 오프로딩 증상. `-C` 없으면 dns.log 자체가 생기지 않는다.
- 루트 질의: Zeek 가 `query` 를 빈 문자열로 남긴다 → 탐지기에서 `qtype=NS` 이고 이름이 빈 정상 응답은 EMPTY_DOMAIN 예외로 두는 것을 제안.
- dnsmasq 설치 직후 53번 포트 충돌, Zeek 가 NAT 쪽을 보는 문제는 이 환경에선 해당 없음 (netns 라 systemd-resolved·NAT 질의가 캡처 인터페이스에 없음).
- 가이드 4절대로 하면 dnsmasq 로그는 `/var/log` 에만 남고 다음 실행 때 비워지므로, 끝나고 `cp /var/log/dnsmasq-guard.log $RUN/` 로 실행 폴더에 남길 것.

## 5. 출발지별 행동 (30분, Zeek dns.log + conn.log)

| 출발지 | 역할 | 쿼리 | NXDOMAIN | 평균 길이 | 첫 라벨 엔트로피 | 반복 간격 CV | 쿼리당 상향 바이트 |
|---|---|---|---|---|---|---|---|
| .21 .22 .26 .27 | 일반 사용자 | 1,193~1,276 | 0% | 14.6~14.8 | 0.83~0.88 | 0.96~1.01 | 55.6~55.8 |
| .20 | 관리자 | 629 | 0% | 15.1 | 1.01 | 0.94 | 56.1 |
| .23 | C2 비콘 | 120 (도메인 1개) | 0% | 20 | 3.42 | **0.017** (14.99초) | 61.0 |
| .24 | DGA | 180 (전부 고유) | **100%** | 15.1 | 3.05 | — | 56.1 |
| .25 | DNS 터널 | 173 (전부 고유) | 50.9% (4.2 참고) | **146** | **4.51** | — | **187** |

규칙 없이도 감염 역할이 숫자로 갈린다 → 생성 데이터가 의도한 패턴을 실제 캡처에 담고 있다.

## 6. 보완 규칙 시뮬레이션 (참고용)

`analyze_traffic.py` 의 후보 규칙을 현재 규칙에 더해 실시간 처리처럼(그 시점까지 본 로그만) 적용했다.

| 후보 | 내용 |
|---|---|
| NXDOMAIN_BURST | 같은 출발지 60초 안에 서로 다른 NXDOMAIN 10건 이상 |
| PERIODIC_BEACON | 같은 (출발지, 이름) 6번째부터 최근 5개 간격 CV ≤ 0.1, 평균 ≥ 5초 |
| TYPOSQUAT / IDN_HOMOGRAPH | 보호 브랜드와 편집거리 1, 브랜드+피싱 단어, xn-- 라벨의 혼동 문자 정규화 |
| TUNNEL_PATTERN | 같은 상위 도메인으로 300초 안에 고유 하위이름 10개 이상 + 평균 엔트로피 ≥ 3.5 |
| 오탐 보정 | 허용목록(abc.xyz 등), 정상 루트 NS 질의 제외 |

| 데이터 | 현재 규칙 탐지율 / 오탐 | 보완 규칙 탐지율 / 오탐 |
|---|---|---|
| A·S300 (5분) | 60.7% / 4건 | 89.9% / 0건 |
| B (30분) | 61.0% / 72건 (1.31%) | 90.0% / 0건 — 미탐 54건은 DGA 폭주의 처음 9건 × 6회 |
| S24h (24시간) | 62.2% / 3,456건 (1.31%) | 90.6% / **51건 (0.02%), 전부 PERIODIC_BEACON** (우연히 간격이 고른 인기 도메인) |

주의: 공격 데이터와 후보 규칙을 같은 사람이 만들었으므로 탐지율은 낙관적이다. 비콘 규칙은 간격 수를 늘리고 업데이트 확인·NTP 같은 정상 주기 트래픽 허용목록이 필요하다.


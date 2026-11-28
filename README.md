# Guard 테스트베드 자체 테스트 

`testbed-data-guide.md` 의 VirtualBox Host-only 테스트베드 **DNS 쿼리 로그(dnsmasq)** 와 **트래픽 로그(Zeek `dns.log`·`conn.log`)** 를
수집·분석한 결과와 그때 쓴 파일 전부다.

## 핵심 결과

| 항목 | 결과 |
|---|---|
| 수집 건수 3중 확인 (5분, 가이드 4절 그대로) | 전송 382 = dnsmasq `query[` 382 = Zeek 변환 382 · 누락 0 · NO_RESPONSE 0 |
| 수집 건수 (30분, `--benign-rate 3`, OS 소음 포함) | 6,038 + 66 = 6,104 = 6,104 = 6,104 |
| 현재 규칙 (30분, 쿼리 단위) | 탐지율 61.0% (329/539) · 오탐률 1.31% (72/5,496) · 규칙 불일치 0 |
| 업스트림 누출 | 가이드대로 만든 dnsmasq 설정에서 터널링 TXT 질의 8건 forward → `local=` 보완 후 0건 |
| 보완 규칙 시뮬레이션 (참고용) | 30분: 탐지율 90.0% · 오탐 0건 / 24시간 합성: 오탐 51건 (0.02%) |

## 폴더 구성

### 테스트에 사용한 파일

| 경로 | 내용 |
|---|---|
| `dns_detector.py` | 현재 규칙(SUSPICIOUS_TLD · LONG_DOMAIN · EMPTY_DOMAIN) 재구성 탐지기 |
| `testbed/gen_testdata.py` | `live`: manifest.csv + dnsmasq 시나리오 도메인 설정 / `synthetic`: 탐지기 입력 형식 CSV (edge case 17행 포함) |
| `testbed/dnsmasq-guard.conf` | sensor DNS 설정 — **누출 보완판** (`local=/tld/` 추가) |
| `testbed/dnsmasq-guard.asis.conf` | 가이드 설명대로 만든 원래 설정 (5분 실행 A 에 사용, 누출 재현) |
| `testbed/run_queries.py` | client 에서 manifest 재생 (`dig -b <출발지>`, `+tries=1`), 행별 기록 `sent.csv` |
| `testbed/zeek_to_csv.py` | Zeek `dns.log` (TSV/JSON/.gz) → 탐지기 입력 CSV + 정답(`gt_*`) 부착 |
| `testbed/evaluate.py` | [1] 규칙 일치 [2] 혼동 행렬 [3] 시나리오별 [4] CSV 수식 주입 셀 점검 |
| `testbed/analyze_traffic.py` | (추가) 출발지별 행동 프로파일, 시나리오 신호 검증, 업스트림 누출 점검, 보완 규칙 시뮬레이션 |
| `testbed/out/` | 5분 실행용 `manifest.csv`, `guard-lab-domains.conf` (+ 가이드 5절 합성 예시) |
| `testbed/out-1800/` | 30분 실행용 `manifest.csv`, `guard-lab-domains.conf` |
| `testbed/lab/` | 샌드박스 전용: 네임스페이스 테스트베드(`setup_netns.sh`), 가짜 업스트림 DNS(`fake_upstream.py`), OS 소음(`os_noise.py`), 실행·후처리 스크립트 |

각 실행 폴더의 `config/` 에 **그 실행에서 실제로 쓴** dnsmasq 설정과 manifest 가 그대로 들어 있다.

### 테스트 후 생성된 데이터

| 실행 폴더 | 내용 |
|---|---|
| `runs/A-20261127-0051-300s/` | 실트래픽 5분 — 가이드 4절 그대로 (Zeek 실시간 `-C -i enp0s8 -f "port 53"`, 가이드 원본 dnsmasq 설정) |
| `runs/B-20261127-0019-1800s/` | 실트래픽 30분 — `--benign-rate 3`, OS 백그라운드 조회 포함, 보완 dnsmasq 설정 (tcpdump → `zeek -C -r`) |
| `runs/S-synthetic/rule300/` | 합성 5분 — 규칙 기능 검증 (edge case 포함) |
| `runs/S-synthetic/perf/` | 합성 24시간 (290,786행) — 성능·부하. 큰 CSV 2개는 `.gz` 로 압축 |
| `runs/dryrun-speed10/` | 10배속 사전 점검 — 누출 최초 발견, `-C` 없는 Zeek 실험 |
| `dashboard/` | 대시보드에 쓴 집계 CSV (`runs_summary`, `scenario_results`, `per_minute`, `profiles`, `signals`) |

실행 폴더 안 파일:

| 파일 | 만든 단계 | 내용 |
|---|---|---|
| `sent.csv` | run_queries.py | 행별 전송 시각·지연·응답 상태 |
| `dnsmasq-guard.log` | dnsmasq | DNS 쿼리 로그 (`query[A] … from …`, `forwarded`, `config`) |
| `dns.log`, `conn.log`, `packet_filter.log` | Zeek | 트래픽 로그 (JSON 줄) |
| `capture.pcap` | tcpdump | 원본 패킷 (Zeek 오프라인 재분석용) |
| `dns_logs.csv` | zeek_to_csv.py | 탐지기 입력 + 정답 컬럼 (`gt_label`, `gt_scenario`, `gt_reasons`, `gt_seq`) |
| `dns_alerts.csv` | dns_detector.py | 위 행 전부 + `is_suspicious`, `reasons` |
| `eval.txt` | evaluate.py | 규칙 일치·혼동 행렬·시나리오별 결과 |
| `analysis.json`, `analysis.txt` | analyze_traffic.py | 출발지 프로파일, 신호 검증, 누출 점검, 보완 규칙 결과 |
| `counts.txt` | postprocess.sh | 건수 3중 확인 |
| `fake-upstream.log` | fake_upstream.py | 업스트림(가짜 인터넷)이 받은 질의 — 누출 확인용 |
| `checksum.json`, `zeek_offline_*/` | (A 만) | 같은 pcap 을 `-C` 있이/없이 분석한 비교 |

## 다시 써 보기

```bash
# 24시간 합성 CSV 압축 풀기 (또는 같은 seed 로 다시 생성)
gunzip -k runs/S-synthetic/perf/*.csv.gz
python3 testbed/gen_testdata.py synthetic -o /tmp/perf --duration 86400 --benign-rate 3 --seed 42 --start 2026-11-20T00:00:00

# 원본 탐지기로 다시 평가 (팀 저장소 루트의 원본 dns_detector.py 경로로 바꿔서)
python3 ../dns_detector.py --input runs/B-20261127-0019-1800s/dns_logs.csv --output /tmp/orig_alerts.csv > /dev/null
python3 testbed/evaluate.py /tmp/orig_alerts.csv
```

## 안전

- 시나리오 악성 도메인은 전부 합성 이름이다(`.test`, `lab.example`, 무작위 DGA, 싱크홀 TLD). 실제 위협 피드 도메인이나 악성코드 샘플은 쓰지 않았다.
- 주소는 랩 대역(192.168.56.0/24, 10.0.2.0/24)과 문서용 대역(192.0.2.0/24 싱크홀, 203.0.113.0/24 가짜 정상 응답)뿐이다.

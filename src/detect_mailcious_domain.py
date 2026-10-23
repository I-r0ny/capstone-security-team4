
import csv
import argparse
from pathlib import Path

# 프로젝트 테스트용 기준
MAX_DOMAIN_LENGTH = 100

# 조직 정책에 따라 수정할 수 있는 의심 TLD 목록
SUSPICIOUS_TLDS = {
    "test",
    "top",
    "xyz",
    "click",
    "work",
}

REQUIRED_COLUMNS = {
    "event_id",
    "timestamp",
    "src_ip",
    "query_name",
    "query_type",
    "response_code",
    "answer_ip",
    "ttl",
}


def analyze_domain(domain):
    """도메인 길이와 TLD를 검사하고 탐지 결과를 반환한다."""
    domain = (domain or "").strip().rstrip(".").lower()

    reasons = []

    if not domain:
        return {
            "domain_length": 0,
            "tld": "",
            "suspicious": True,
            "reasons": "EMPTY_DOMAIN",
        }

    labels = domain.split(".")
    tld = labels[-1] if len(labels) > 1 else ""

    # 전체 도메인 길이 검사
    if len(domain) > MAX_DOMAIN_LENGTH:
        reasons.append("LONG_DOMAIN")

    # DNS 라벨은 일반적으로 63자 이하여야 함
    if any(len(label) > 63 for label in labels):
        reasons.append("LONG_LABEL")

    # 의심 TLD 검사
    if tld in SUSPICIOUS_TLDS:
        reasons.append("SUSPICIOUS_TLD")

    return {
        "domain_length": len(domain),
        "tld": tld,
        "suspicious": bool(reasons),
        "reasons": "|".join(reasons) if reasons else "NONE",
    }


def process_csv(input_path, output_path):
    input_path = Path(input_path)
    output_path = Path(output_path)

    if not input_path.is_file():
        raise FileNotFoundError(
            f"입력 CSV 파일을 찾을 수 없습니다: {input_path}"
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)

    with input_path.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("CSV 헤더가 없습니다.")

        missing = REQUIRED_COLUMNS - set(reader.fieldnames)
        if missing:
            raise ValueError(
                f"필수 컬럼이 없습니다: {', '.join(sorted(missing))}"
            )

        output_fields = list(reader.fieldnames) + [
            "domain_length",
            "tld",
            "suspicious",
            "reasons",
        ]

        total = 0
        alert_count = 0

        with output_path.open(
            "w", encoding="utf-8-sig", newline=""
        ) as out_file:
            writer = csv.DictWriter(
                out_file, fieldnames=output_fields
            )
            writer.writeheader()

            for row in reader:
                result = analyze_domain(row.get("query_name", ""))

                row["domain_length"] = result["domain_length"]
                row["tld"] = result["tld"]
                row["suspicious"] = result["suspicious"]
                row["reasons"] = result["reasons"]

                writer.writerow(row)
                total += 1

                if result["suspicious"]:
                    alert_count += 1
                    print(
                        f"[ALERT] "
                        f"event_id={row.get('event_id', '')} "
                        f"src_ip={row.get('src_ip', '')} "
                        f"domain={row.get('query_name', '')} "
                        f"reason={result['reasons']}"
                    )

    print("\n분석 완료")
    print(f"전체 로그: {total}")
    print(f"의심 로그: {alert_count}")
    print(f"결과 파일: {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="DNS CSV 도메인 탐지 도구"
    )
    parser.add_argument(
        "--input",
        default="data/dns_logs.csv",
        help="입력 DNS CSV 경로",
    )
    parser.add_argument(
        "--output",
        default="results/dns_alerts.csv",
        help="분석 결과 CSV 경로",
    )
    args = parser.parse_args()

    try:
        process_csv(args.input, args.output)
    except (OSError, ValueError, csv.Error) as error:
        raise SystemExit(f"오류: {error}")


if __name__ == "__main__":
    main()

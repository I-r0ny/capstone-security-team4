import os
import random
import sys
import time
from datetime import datetime
from pathlib import Path
import altair as alt
import pandas as pd
import streamlit as st


def resolve_data_file(filename: str) -> Path:
	app_dir = Path(__file__).resolve().parent
	exe_dir = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else app_dir
	meipass_dir = Path(getattr(sys, "_MEIPASS", app_dir))

	candidates = [
		app_dir / filename,
		app_dir / "data" / filename,
		app_dir / "logs" / filename,
		exe_dir / filename,
		exe_dir / "_internal" / filename,
		meipass_dir / filename,
		Path.cwd() / filename,
	]

	for path in candidates:
		if path.exists():
			return path

	return app_dir / filename


def load_dns_dataframe() -> pd.DataFrame:
	alerts_path = resolve_data_file("dns_alerts.csv")
	logs_path = resolve_data_file("dns_logs.csv")

	if alerts_path.exists():
		return pd.read_csv(alerts_path)
	if logs_path.exists():
		return pd.read_csv(logs_path)
	return pd.DataFrame()


st.set_page_config(page_title="보안 대시보드", layout="wide")

st.sidebar.title("탐지 시스템 메뉴")
menu = st.sidebar.radio(
	"이동할 페이지를 선택하세요:",
	["실시간 트래픽 모니터링", "악성 도메인 차단 목록", "시스템 로그 분석"]
)

st.sidebar.divider()
st.sidebar.subheader("⏱️ 실시간 로그 시뮬레이션")

auto_refresh = st.sidebar.checkbox("자동 새로고침 활성화", value=False)
refresh_interval = st.sidebar.slider("갱신 주기 (초)", min_value=2, max_value=15, value=5)
simulate_once = st.sidebar.button("실시간 로그 1건 시뮬레이션 추가")

if simulate_once:
	dns_target = resolve_data_file("dns_alerts.csv") if resolve_data_file("dns_alerts.csv").exists() else resolve_data_file("dns_logs.csv")
	if dns_target.exists():
		cur_df = pd.read_csv(dns_target)
		now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
		sample_candidates = [
			("check-update-security.test", "A", "NXDOMAIN", 1, "SUSPICIOUS_TLD"),
			("auth-token-sync-99x.example.invalid", "TXT", "NXDOMAIN", 1, "HIGH_ENTROPY"),
			("portal.local-service.lan", "A", "NOERROR", 0, "NONE"),
		]
		q_name, q_type, r_code, susp, reason = random.choice(sample_candidates)

		new_row = {col: "" for col in cur_df.columns}
		if "timestamp" in new_row:
			new_row["timestamp"] = now_str
		elif "ts" in new_row:
			new_row["ts"] = now_str
		if "query_name" in new_row:
			new_row["query_name"] = q_name
		if "query_type" in new_row:
			new_row["query_type"] = q_type
		if "response_code" in new_row:
			new_row["response_code"] = r_code
		elif "rcode" in new_row:
			new_row["rcode"] = r_code
		if "suspicious" in new_row:
			new_row["suspicious"] = susp
		if "reasons" in new_row:
			new_row["reasons"] = reason

		updated_df = pd.concat([cur_df, pd.DataFrame([new_row])], ignore_index=True)
		updated_df.to_csv(dns_target, index=False)
		st.sidebar.success(f"로그 추가 완료 ({q_name})")
		st.rerun()

# 실시간 트래픽 모니터링
if menu == "실시간 트래픽 모니터링":
	st.title("지역 네트워크 악성 도메인 및 트래픽 실시간 탐지 대시보드")
	st.write("현재 선택된 메뉴 : 실시간 트래픽 모니터링")

	dns_df = load_dns_dataframe()

	if dns_df.empty:
		st.warning("DNS 로그 파일(dns_alerts.csv 또는 dns_logs.csv)을 찾을 수 없습니다.")
	else:
		total_dns = len(dns_df)
		noerror_count = len(dns_df[dns_df['response_code'] == 'NOERROR']) if 'response_code' in dns_df.columns else 0

		if 'suspicious' in dns_df.columns:
			alert_count = len(dns_df[dns_df['suspicious'].isin([1, True, '1', 'True'])])
		else:
			alert_count = 0

		# 위험도 관련 탐지 추가 예정
		st.subheader("탐지 현황 요약")
		col1, col2, col3, col4 = st.columns(4)
		col1.metric(label="전체 DNS 로그", value=f"{total_dns}건")
		col2.metric(label="정상 응답 (NOERROR)", value=f"{noerror_count}건")
		col3.metric(label="의심 도메인 탐지", value=f"{alert_count}건", delta=f"-{alert_count}" if alert_count > 0 else "Safe", delta_color="inverse")
		col4.metric(label="탐지 상태", value="정상 작동중", delta="Live")

		st.divider()

		st.subheader("DNS 로그 검색 및 필터링")
		filter_col1, filter_col2 = st.columns(2)

		with filter_col1:
			search_domain = st.text_input("도메인 이름(query_name) 검색", "")
		with filter_col2:
			response_options = ["전체"] + list(dns_df['response_code'].dropna().unique()) if 'response_code' in dns_df.columns else ["전체"]
			selected_response = st.selectbox("응답 코드 필터", response_options)

		filtered_dns_df = dns_df.copy()
		if search_domain and 'query_name' in filtered_dns_df.columns:
			filtered_dns_df = filtered_dns_df[filtered_dns_df['query_name'].str.contains(search_domain, case=False, na=False)]
		if selected_response != "전체" and 'response_code' in filtered_dns_df.columns:
			filtered_dns_df = filtered_dns_df[filtered_dns_df['response_code'] == selected_response]

		st.divider()

		left_col, right_col = st.columns([1.2, 1])

		with left_col:
			st.subheader("실시간 DNS 탐지 로그 목록")
			st.success("DNS 로그 CSV 데이터 연동 성공")
			st.dataframe(filtered_dns_df, use_container_width=True)

		with right_col:
			st.subheader("응답 코드 분포 차트")
			if 'response_code' in dns_df.columns:
				response_counts = dns_df['response_code'].value_counts().reset_index()
				response_counts.columns = ['response_code', 'count']

				chart = alt.Chart(response_counts).mark_bar(size=40).encode(
					x=alt.X('response_code:N', axis=alt.Axis(labelAngle=0), title='응답 코드'),
					y=alt.Y('count:Q', title='건수')
				).properties(height=280)

				st.altair_chart(chart, use_container_width=True)
			else:
				st.info("응답 코드 데이터가 없습니다.")

# 악성 도메인 차단
elif menu == "악성 도메인 차단 목록":
	st.title("악성 도메인 차단 목록 및 트래픽 관리")
	st.write("현재 선택된 메뉴 : 악성 도메인 차단 목록")

	flow_path = resolve_data_file("flow_logs.csv")
	if not flow_path.exists():
		st.error("로그 파일 탐색 실패")
	else:
		try:
			flow_df = pd.read_csv(flow_path)

			total_flows = len(flow_df)
			tcp_count = len(flow_df[flow_df['proto'].astype(str).str.upper() == 'TCP']) if 'proto' in flow_df.columns else 0
			udp_count = len(flow_df[flow_df['proto'].astype(str).str.upper() == 'UDP']) if 'proto' in flow_df.columns else 0

			st.subheader("트래픽 흐름 요약")
			col1, col2, col3 = st.columns(3)
			col1.metric(label="전체 플로우 수", value=f"{total_flows}건")
			col2.metric(label="TCP 프로토콜", value=f"{tcp_count}건")
			col3.metric(label="UDP 프로토콜", value=f"{udp_count}건")

			st.divider()

			st.subheader("네트워크 플로우 필터링")
			proto_options = ["전체"] + list(flow_df['proto'].dropna().unique()) if 'proto' in flow_df.columns else ["전체"]
			selected_proto = st.selectbox("프로토콜 필터", proto_options)

			filtered_flow_df = flow_df.copy()
			if selected_proto != "전체" and 'proto' in filtered_flow_df.columns:
				filtered_flow_df = filtered_flow_df[filtered_flow_df['proto'] == selected_proto]

			st.divider()

			left_col, right_col = st.columns([1.2, 1])

			with left_col:
				st.subheader(f"네트워크 플로우 상세 로그 (검색 결과: {len(filtered_flow_df)}건)")
				st.success("flow 로그 CSV 데이터 연동 및 필터 적용 성공")
				st.dataframe(filtered_flow_df, use_container_width=True)

			with right_col:
				st.subheader("프로토콜별 트래픽 분포 차트")
				if 'proto' in flow_df.columns:
					protocol_counts = flow_df['proto'].value_counts().reset_index()
					protocol_counts.columns = ['proto', 'count']

					chart = alt.Chart(protocol_counts).mark_bar(size=40).encode(
						x=alt.X('proto:N', axis=alt.Axis(labelAngle=0), title='프로토콜'),
						y=alt.Y('count:Q', title='건수')
					).properties(height=280)

					st.altair_chart(chart, use_container_width=True)
				else:
					st.info("프로토콜 데이터가 없습니다.")

		except Exception as e:
			st.error(f"로그 파일 처리 중 오류 발생: {e}")

# 시스템 로그 분석
elif menu == "시스템 로그 분석":
	st.title("시스템 로그 및 트래픽 분석")
	st.write("현재 선택된 메뉴 : 시스템 로그 분석")

	analysis_df = load_dns_dataframe()

	if not analysis_df.empty and 'suspicious' in analysis_df.columns:
		alert_df = analysis_df[analysis_df['suspicious'].isin([1, True, '1', 'True'])]
		total_alerts = len(alert_df)
		total_logs = len(analysis_df)
		alert_rate = (total_alerts / total_logs) * 100 if total_logs > 0 else 0

		st.subheader("보안 위협 탐지 통계 리포트")
		stat_col1, stat_col2, stat_col3 = st.columns(3)
		stat_col1.metric(label="총 분석 로그수", value=f"{total_logs}건")
		stat_col2.metric(label="위협 탐지 건수", value=f"{total_alerts}건", delta=f"{alert_rate:.1f}% 위협율", delta_color="inverse")
		stat_col3.metric(label="시스템 보안 등급", value="주의" if total_alerts > 0 else "안전", delta="Monitor")

		st.divider()

		left_report, right_report = st.columns([1.3, 1])

		with left_report:
			st.subheader("의심 도메인 경고 상세 목록")
			if total_alerts > 0:
				st.warning(f"총 {total_alerts}건의 의심 도메인이 탐지되었습니다.")
				st.dataframe(alert_df, use_container_width=True)
			else:
				st.success("탐지된 의심 도메인이 없습니다. 안전한 상태입니다!")

		with right_report:
			st.subheader("탐지 사유 분석")
			reason_series = alert_df['reasons'].dropna().astype(str).str.strip() if (total_alerts > 0 and 'reasons' in alert_df.columns) else pd.Series(dtype=str)
			reason_series = reason_series[~reason_series.isin(["", "NONE", "None", "nan"])]
			if total_alerts > 0 and not reason_series.empty:
				reason_counts = reason_series.value_counts().reset_index()
				reason_counts.columns = ['reason', 'count']

				chart = alt.Chart(reason_counts).mark_bar(size=50).encode(
					x=alt.X('reason:N', axis=alt.Axis(labelAngle=0), title='탐지 사유'),
					y=alt.Y('count:Q', title='탐지 건수')
				).properties(height=280)

				st.altair_chart(chart, use_container_width=True)
			else:
				st.info("시각화할 탐지 사유 데이터가 없습니다.")

	else:
		st.warning("탐지 결과 파일이 존재하지 않거나, 'suspicious' 컬럼을 찾을 수 없습니다. 스크립트를 먼저 실행해 주세요.")

if auto_refresh:
	time.sleep(refresh_interval)
	st.rerun()
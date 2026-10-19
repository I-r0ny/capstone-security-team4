import streamlit as st
import pandas as pd

st.set_page_config(page_title="보안 대시보드", layout="wide")

st.sidebar.title("탐지 시스템 메뉴")
menu = st.sidebar.radio(
	"이동할 페이지를 선택하세요:",
	["실시간 트래픽 모니터링", "악성 도메인 차단 목록", "시스템 로그 분석"]
)

# 실시간 트래픽 모니터링
if menu == "실시간 트래픽 모니터링":
	st.title("지역 네트워크 악성 도메인 및 트래픽 실시간 탐지 대시보드")
	st.write("현재 선택된 메뉴 : 실시간 트래픽 모니터링")

	dns_df = pd.read_csv("dns_logs.csv")

	total_dns = len(dns_df)
	noerror_count = len(dns_df[dns_df['response_code'] == 'NOERROR'])
	nxdomain_count = len(dns_df[dns_df['response_code'] == 'NXDOMAIN'])

	# 위험도 관련 탐지 추가 예정
	st.subheader("탐지 현황 요약")
	col1, col2, col3, col4 = st.columns(4)
	col1.metric(label="전체 DNS 로그", value=f"{total_dns}건")
	col2.metric(label="정상 응답 (NOERROR)", value=f"{noerror_count}건")
	col3.metric(label="도메인 없음 (NXDOMAIN)", value=f"{nxdomain_count}건")
	col4.metric(label="탐지 상태", value="정상 작동중", delta="Live")

	st.divider()

	left_col, right_col = st.columns([1.2, 1])
	
	with left_col:
		st.subheader("실시간 DNS 탐지 로그 목록")
		st.success("DNS 로그 CSV 데이터 연동 성공")
		st.dataframe(dns_df, use_container_width=True)

	with right_col:
		st.subheader("응답 코드 분포 차트")
		response_counts = dns_df['response_code'].value_counts()
		st.bar_chart(response_counts, use_container_width=True)

# 악성 도메인 차단
elif menu == "악성 도메인 차단 목록":
	st.title("악성 도메인 차단 목록 및 트래픽 관리")
	st.write("현재 선택된 메뉴 : 악성 도메인 차단 목록")

	try:
		flow_df = pd.read_csv("flow_logs.csv")

		total_flows = len(flow_df)
		tcp_count = len(flow_df[flow_df['protocol'] == 'TCP'])
		udp_count = len(flow_df[flow_df['protocol'] == 'UDP'])

		st.subheader("트래픽 흐름 요약")
		col1, col2, col3 = st.columns(3)
		col1.metric(label="전체 플로우 수", value=f"{total_flows}건")
		col2.metric(label="TCP 프로토콜", value=f"{tcp_count}건")
		col3.metric(label="UDP 프로토콜", value=f"{udp_count}건")

		st.divider()

		left_col, right_col = st.columns([1.2, 1])

		with left_col:
			st.subheader("네트워크 플로우 상세 로그")
			st.success("flow 로그 CSV 데이터 연동 성공")
			st.dataframe(flow_df, use_container_width=True)

		with right_col:
			st.subheader("프로토콜별 트래픽 분포 차트")
			protocol_counts = flow_df['protocol'].value_counts()
			st.bar_chart(protocol_counts, use_container_width=True)

	except FileNotFoundError:
		st.error("로그 파일 탐색 실패")

# 시스템 로그 분석
elif menu == "시스템 로그 분석":
	st.title("시스템 로그 및 트래픽 분석")
	st.write("현재 선택된 메뉴 : 시스템 로그 분석")
	st.warning("로그 분석 결과 및 시각화 그래프 추가 예정")
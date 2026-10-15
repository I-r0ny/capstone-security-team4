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

	st.subheader("탐지 현황 요약")
	col1, col2, col3, col4 = st.columns(4)
	col1.metric(label="High 위험도", value="1건", delta="0")
	col2.metric(label="Medium 위험도", value="1건", delta="+1건")
	col3.metric(label="Low 위험도", value="0건", delta="0")
	col4.metric(label="전체 탐지 건수", value="2건", delta="+1건")

	st.subheader("최근 탐지된 악성 도메인 샘플 목록")
	sample_data = {
		"detection_time" : ["2026-10-05 20:00", "2026-10-05 20:10"],
		"domain_address" : ["malicious-site.com", "fake-login.net"],
		"risk_level" : ["High", "medium"]
	}
	st.dataframe(pd.DataFrame(sample_data))

# 악성 도메인 차단
elif menu == "악성 도메인 차단 목록":
	st.title("악성 도메인 차단 목록 관리")
	st.write("현재 선택된 메뉴 : 악성 도메인 차단 목록")
	st.info("로그 데이터 기반의 차단된 도메인 리스트 출력 예정")

	block_data = {
		"차단 시간" : ["2026-10-05 19:30"],
		"차단된 도메인" : ["bad-block-site.com"],
		"사유" : ["악성코드 유포"]
	}
	st.dataframe(pd.DataFrame(block_data))

# 시스템 로그 분석
elif menu == "시스템 로그 분석":
	st.title("시스템 로그 및 트래픽 분석")
	st.write("현재 선택된 메뉴 : 시스템 로그 분석")
	st.warning("로그 분석 결과 및 시각화 그래프 추가 예정")
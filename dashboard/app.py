import streamlit as st
import pandas as pd

st.title("지역 네트워크 악성 도메인 및 트래픽 실시간 탐지 대시보드")

st.sidebar.title("탐지 시스템 메뉴")
menu = st.sidebar.radio(
	"이동할 페이지를 선택하세요:",
	["실시간 트래픽 모니터링", "악성 도메인 차단 목록", "시스템 로그 분석"]
)

st.write(f"현재 선택된 메뉴 : {menu}")

# 요약 지표 임의 설정 및 위치 확인
st.subheader("탐지 현황 요약")
col1, col2, col3 = st.columns(3)
col1.metric(label="전체 탐지 건수", value="2건", delta="+1건")
col2.metric(label="High 위험도", value="1건", delta="0")
col3.metric(label="Medium 위험도", value="1건", delta="+1건")

# 샘플 목록 데이터 임의 설정 및 위치 확인
st.subheader("최근 탐지된 악성 도메인 샘플 목록")
data = {
	"탐지 시간" : ["2026-10-05 20:00", "2026-10-05 20:10"],
	"도메인 주소" : ["malicious-site.com", "fake-login.net"],
	"위험도" : ["High", "medium"]
}
df = pd.DataFrame(data)
st.dataframe(df)
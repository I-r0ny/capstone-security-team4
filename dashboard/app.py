import streamlit as st
import pandas as pd

st.title("지역 네트워크 악성 도메인 및 트래픽 실시간 탐지 대시보드")

st.sidebar.title("탐지 시스템 메뉴")
menu = st.sidebar.radio(
	"이동할 페이지를 선택하세요:",
	["실시간 트래픽 모니터링", "악성 도메인 차단 목록", "시스템 로그 분석"]
)

st.write(f"현재 선택된 메뉴 : {menu}")

# 샘플 목록 데이터 임의 설정
st.subheader("최근 탐지된 악성 도메인 샘플 목록")
data = {
	"탐지 시간" : ["2026-10-05 20:00", "2026-10-05 20:10"],
	"도메인 주소" : ["malicious-site.com", "fake-login.net"],
	"위험도" : ["High", "medium"]
}
df = pd.DataFrame(data)
st.dataframe(df)
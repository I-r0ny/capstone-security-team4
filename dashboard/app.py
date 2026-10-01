import streamlit as st

st.title("🛡️ 지역 네트워크 악성 도메인 및 트래픽 실시간 탐지 대시보드")

st.sidebar.title("탐지 시스템 메뉴")
menu = st.sidebar.radio(
	"이동할 페이지를 선택하세요:",
	["실시간 트래픽 모니터링", "악성 도메인 차단 목록", "시스템 로그 분석"]
)

st.write(f"현재 선택된 메뉴 : {menu} (추후 기능 구현 예정)")
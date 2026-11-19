import os
import socket
import subprocess
import sys
import time
import webview
from streamlit.web import cli as stcli

WORKER_FLAG = "--_run_streamlit_worker"

def resource_path(relative_path):
    if hasattr(sys, "_MEIPASS"):
        base_path = sys._MEIPASS
    else:
        base_path = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base_path, relative_path)

def wait_for_port(host, port, timeout=15.0):
    start = time.time()
    while time.time() - start < timeout:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            if sock.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.2)
    return False

def run_streamlit_worker(app_path, port):
    sys.argv = [
        "streamlit",
        "run",
        app_path,
        f"--server.port={port}",
        "--server.address=127.0.0.1",
        "--server.headless=true",
        "--browser.gatherUsageStats=false",
        "--global.developmentMode=false",
    ]
    stcli.main()

def main():
    app_path = resource_path("app.py")
    port = 8501

    if WORKER_FLAG in sys.argv:
        run_streamlit_worker(app_path, port)
        return

    if getattr(sys, "frozen", False):
        cmd = [sys.executable, WORKER_FLAG]
    else:
        cmd = [sys.executable, os.path.abspath(__file__), WORKER_FLAG]

    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    proc = subprocess.Popen(cmd, creationflags=creationflags)

    try:
        wait_for_port("127.0.0.1", port)
        url = f"http://127.0.0.1:{port}"

        webview.create_window(
            title="악성 도메인 및 비정상 트래픽 실시간 탐지 대시보드",
            url=url,
            width=1280,
            height=800,
            min_size=(960, 600),
        )
        webview.start()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

if __name__ == "__main__":
    main()
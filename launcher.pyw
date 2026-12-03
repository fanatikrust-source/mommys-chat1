import os, sys, subprocess, time, socket, webbrowser, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PORT = int(os.environ.get("MOMY_PORT", "8777"))
HOST = os.environ.get("MOMY_HOST", "127.0.0.1")
URL = f"http://{HOST}:{PORT}/"

def port_open(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0

def wait_ready(timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(URL + "api/health", timeout=1) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.3)
    return port_open(HOST, PORT)

def start_server():
    env = os.environ.copy()
    env.setdefault("MOMY_HOST", "0.0.0.0")
    env.setdefault("MOMY_PORT", str(PORT))
    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen([sys.executable, str(ROOT / "server.py")], cwd=str(ROOT), env=env, creationflags=creationflags)

def open_app():
    candidates = []
    for name in ("msedge.exe", "chrome.exe"):
        for base in (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)"), os.environ.get("LOCALAPPDATA")):
            if not base:
                continue
            for p in Path(base).rglob(name):
                candidates.append(p)
                break
    for browser in candidates:
        try:
            subprocess.Popen([str(browser), f"--app={URL}", "--user-data-dir=" + str(ROOT / "data" / "browser-profile")], cwd=str(ROOT))
            return
        except Exception:
            pass
    webbrowser.open(URL)

if not port_open(HOST, PORT):
    start_server()
wait_ready()
open_app()

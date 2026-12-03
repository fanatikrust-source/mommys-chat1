import os, sys, socket, subprocess
PORT=int(os.environ.get("MOMY_PORT","8777"))
# best-effort: kill python processes listening on port (Windows)
try:
    out=subprocess.check_output(["powershell","-NoProfile","-Command",f"(Get-NetTCPConnection -LocalPort {PORT} -ErrorAction SilentlyContinue).OwningProcess | Select-Object -Unique"], text=True, errors="ignore")
    for line in out.splitlines():
        line=line.strip()
        if line.isdigit():
            subprocess.call(["taskkill","/PID",line,"/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print("stopped", line)
except Exception as e:
    print(e)

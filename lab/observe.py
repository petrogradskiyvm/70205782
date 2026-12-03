# Сбор телеметрии OpenVPN со шлюза для API.
import json
import os
from pathlib import Path
import ssl
import subprocess
from urllib.request import Request, urlopen

# Статус берётся из systemd и файла OpenVPN текущего шлюза.
def sample(unit, path):
    running = subprocess.run(
        ["/usr/bin/systemctl", "is-active", "--quiet", unit],
        check=False,
    ).returncode == 0
    peers = 0
    if running:
        try:
            peers = sum(
                line.startswith("CLIENT_LIST\t")
                for line in path.read_text().splitlines()
            )
        except FileNotFoundError:
            pass
    return {"running": running, "peers": peers}

if __name__ == "__main__":
    body = sample(
        "openvpn-server@s2s",
        Path("/var/lib/uzsv-vpn/s2s.tsv")
    )
    request = Request(
        "https://10.64.30.10/v1/observe",
        json.dumps(body).encode(),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Uzsv-Observe": os.environ["UZSV_OBSERVE_KEY"]
        }
    )
    tls = ssl.create_default_context(
        cafile="/etc/uzsv-observe/api.crt"
    )
    with urlopen(request, context=tls, timeout=3) as response:
        print("HTTP", response.status)
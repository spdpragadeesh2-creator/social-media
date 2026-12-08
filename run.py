"""Unified LAN launcher for IntraSocial REST API and Streamlit UI."""

from __future__ import annotations

import argparse
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path


def detect_lan_ip() -> str:
    """Best-effort detection of the host's primary LAN IPv4 address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch IntraSocial on the local network.")
    parser.add_argument("--api-port", type=int, default=8000, help="FastAPI server port (default: 8000)")
    parser.add_argument("--ui-port", type=int, default=8501, help="Streamlit UI port (default: 8501)")
    parser.add_argument("--tls-cert", type=str, default=None, help="Optional TLS certificate PEM path")
    parser.add_argument("--tls-key", type=str, default=None, help="Optional TLS private key PEM path")
    parser.add_argument(
        "--seed",
        action="store_true",
        help="Seed sample organization accounts, posts, and encrypted messages if DB is empty",
    )
    args = parser.parse_args()

    root_dir = Path(__file__).resolve().parent
    src_dir = root_dir / "src"
    ui_entry = src_dir / "intrasocial" / "ui" / "app.py"

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else str(src_dir)
    scheme = "https" if (args.tls_cert and args.tls_key) else "http"
    env["INTRASOCIAL_API_URL"] = f"{scheme}://127.0.0.1:{args.api_port}"
    env["INTRASOCIAL_API_PORT"] = str(args.api_port)
    env["INTRASOCIAL_UI_PORT"] = str(args.ui_port)

    if args.seed:
        seed_script = root_dir / "scripts" / "seed_demo.py"
        subprocess.run([sys.executable, str(seed_script)], env=env, check=True)

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "intrasocial.api.app:app",
        "--host",
        "0.0.0.0",
        "--port",
        str(args.api_port),
    ]
    if args.tls_cert and args.tls_key:
        api_cmd.extend(["--ssl-certfile", args.tls_cert, "--ssl-keyfile", args.tls_key])

    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(ui_entry),
        "--server.address",
        "0.0.0.0",
        "--server.port",
        str(args.ui_port),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
    ]
    if args.tls_cert and args.tls_key:
        ui_cmd.extend(["--server.sslCertFile", args.tls_cert, "--server.sslKeyFile", args.tls_key])

    lan_ip = detect_lan_ip()
    print("=" * 64)
    print("IntraSocial LAN Platform Starting")
    print(f"  Local UI:      {scheme}://localhost:{args.ui_port}")
    print(f"  LAN UI:        {scheme}://{lan_ip}:{args.ui_port}")
    print(f"  REST API Docs: {scheme}://{lan_ip}:{args.api_port}/docs")
    print("Press Ctrl+C to shut down both services.")
    print("=" * 64)

    api_proc = subprocess.Popen(api_cmd, env=env)
    time.sleep(1.5)
    ui_proc = subprocess.Popen(ui_cmd, env=env)

    def _shutdown(*_args: object) -> None:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            if api_proc.poll() is not None:
                print(f"API process exited with code {api_proc.returncode}.")
                _shutdown()
                return api_proc.returncode or 1
            if ui_proc.poll() is not None:
                print(f"UI process exited with code {ui_proc.returncode}.")
                _shutdown()
                return ui_proc.returncode or 1
            time.sleep(0.5)
    except KeyboardInterrupt:
        _shutdown()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

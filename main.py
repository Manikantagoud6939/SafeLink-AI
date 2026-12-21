"""Entry point for running SafeLink locally with Uvicorn (HTTP or HTTPS).

Automatically handles:
1. Ensuring the project root is on sys.path and set as working directory.
2. Handing off to Python 3.14 (`py -3.14`) if launched from an interpreter missing FastAPI/Uvicorn.
3. Selecting the next available local port if the default port (8000) is already occupied.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _ensure_dependencies_or_reexec() -> None:
    """If current interpreter lacks fastapi/uvicorn, hand off to py -3.14 if available."""
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
        return
    except ImportError:
        pass

    if os.environ.get("SAFELINK_REEXEC_DONE") == "1":
        print(
            "ERROR: Required dependencies (fastapi, uvicorn) are missing.\n"
            "Install them with: pip install -r requirements.txt"
        )
        sys.exit(1)

    py_launcher = shutil.which("py")
    if py_launcher:
        env = os.environ.copy()
        env["SAFELINK_REEXEC_DONE"] = "1"
        print("Switching to Python 3.14 (`py -3.14`) where SafeLink dependencies are installed...")
        result = subprocess.run([py_launcher, "-3.14", str(Path(__file__).resolve()), *sys.argv[1:]], env=env)
        sys.exit(result.returncode)

    print(
        "ERROR: FastAPI/Uvicorn not found in current Python environment.\n"
        "Run: pip install -r requirements.txt"
    )
    sys.exit(1)


def _find_available_port(host: str, preferred_port: int, max_offset: int = 10) -> int:
    """Return preferred_port if free, otherwise the next available port."""
    bind_host = "0.0.0.0" if host in ("0.0.0.0", "::", "") else host
    for offset in range(max_offset + 1):
        candidate = preferred_port + offset
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((bind_host, candidate))
                return candidate
            except OSError:
                continue
    return preferred_port


def _get_local_ipv4_addresses() -> list[str]:
    """Discover non-loopback local IPv4 addresses for multi-device LAN access."""
    ips: list[str] = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = str(info[4][0])
            if not ip.startswith("127.") and not ip.startswith("169.254.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def main() -> None:
    _ensure_dependencies_or_reexec()

    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))
    os.chdir(BASE_DIR)

    import uvicorn
    from config import settings

    use_tls = (
        bool(settings.SSL_CERTFILE.strip())
        and bool(settings.SSL_KEYFILE.strip())
        and Path(settings.SSL_CERTFILE).exists()
        and Path(settings.SSL_KEYFILE).exists()
    )
    scheme = "https" if use_tls else "http"

    chosen_port = _find_available_port(settings.HOST, settings.PORT)
    if chosen_port != settings.PORT:
        print(
            f"Note: Port {settings.PORT} is already in use; starting SafeLink v{settings.APP_VERSION} "
            f"on port {chosen_port} instead."
        )

    lan_ips = _get_local_ipv4_addresses() if settings.HOST in ("0.0.0.0", "::", "") else []
    origins_to_add = [
        f"{scheme}://127.0.0.1:{chosen_port}",
        f"{scheme}://localhost:{chosen_port}",
    ] + [f"{scheme}://{ip}:{chosen_port}" for ip in lan_ips]
    for origin in origins_to_add:
        if origin not in settings.ALLOWED_ORIGINS:
            settings.ALLOWED_ORIGINS.append(origin)

    print(f"Starting {settings.APP_NAME} v{settings.APP_VERSION}")
    print(f"  Local access:   {scheme}://127.0.0.1:{chosen_port}")
    for ip in lan_ips:
        print(f"  Network access: {scheme}://{ip}:{chosen_port}  (phones / other devices on same Wi-Fi)")

    if use_tls:
        uvicorn.run(
            "backend.api:app",
            host=settings.HOST,
            port=chosen_port,
            reload=settings.DEBUG,
            proxy_headers=settings.TRUST_PROXY_HEADERS,
            forwarded_allow_ips="127.0.0.1" if settings.TRUST_PROXY_HEADERS else None,
            ssl_certfile=settings.SSL_CERTFILE,
            ssl_keyfile=settings.SSL_KEYFILE,
        )
    else:
        uvicorn.run(
            "backend.api:app",
            host=settings.HOST,
            port=chosen_port,
            reload=settings.DEBUG,
            proxy_headers=settings.TRUST_PROXY_HEADERS,
            forwarded_allow_ips="127.0.0.1" if settings.TRUST_PROXY_HEADERS else None,
        )


if __name__ == "__main__":
    main()

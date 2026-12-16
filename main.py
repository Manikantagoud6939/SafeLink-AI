"""Entry point for running SafeLink AI locally with Uvicorn (HTTP or HTTPS).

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
        print("Switching to Python 3.14 (`py -3.14`) where SafeLink AI dependencies are installed...")
        result = subprocess.run([py_launcher, "-3.14", str(Path(__file__).resolve()), *sys.argv[1:]], env=env)
        sys.exit(result.returncode)

    print(
        "ERROR: FastAPI/Uvicorn not found in current Python environment.\n"
        "Run: pip install -r requirements.txt"
    )
    sys.exit(1)


def _find_available_port(host: str, preferred_port: int, max_offset: int = 10) -> int:
    """Return preferred_port if free, otherwise the next available port."""
    for offset in range(max_offset + 1):
        candidate = preferred_port + offset
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, candidate))
                return candidate
            except OSError:
                continue
    return preferred_port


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
            f"Note: Port {settings.PORT} is already in use; starting SafeLink AI v{settings.APP_VERSION} "
            f"on port {chosen_port} instead."
        )

    print(f"Starting {settings.APP_NAME} v{settings.APP_VERSION} on {scheme}://{settings.HOST}:{chosen_port}")

    run_kwargs = {
        "app": "backend.api:app",
        "host": settings.HOST,
        "port": chosen_port,
        "reload": settings.DEBUG,
    }
    if use_tls:
        run_kwargs["ssl_certfile"] = settings.SSL_CERTFILE
        run_kwargs["ssl_keyfile"] = settings.SSL_KEYFILE

    uvicorn.run(**run_kwargs)


if __name__ == "__main__":
    main()

"""Entry point for running SafeLink AI locally with Uvicorn."""

from __future__ import annotations

import uvicorn

from backend.api import app
from config import settings


if __name__ == "__main__":
    print(f"Starting {settings.APP_NAME} v{settings.APP_VERSION} on http://{settings.HOST}:{settings.PORT}")
    uvicorn.run(
        "backend.api:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
    )

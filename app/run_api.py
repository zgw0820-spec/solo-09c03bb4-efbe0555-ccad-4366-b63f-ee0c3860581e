"""Entry point: run the FastAPI ingestion service with uvicorn."""

from __future__ import annotations

import logging
import os

import uvicorn

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)


def main() -> None:
    uvicorn.run(
        "app.api:app",
        host=os.environ.get("API_LISTEN_HOST", "0.0.0.0"),
        port=int(os.environ.get("API_LISTEN_PORT", "8080")),
        log_level=os.environ.get("LOG_LEVEL", "info").lower(),
    )


if __name__ == "__main__":
    main()

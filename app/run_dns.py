"""Entry point: run the authoritative UDP DNS server."""

from __future__ import annotations

import logging
import os
import threading

from .config import load_settings
from .dns_server import create_server


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logger = logging.getLogger("dns.main")
    settings = load_settings()
    server, resolver = create_server(settings)

    reloader = threading.Thread(target=resolver.run_reloader, name="snapshot-reloader", daemon=True)
    reloader.start()
    logger.info(
        "authoritative DNS for zone %s listening on udp://%s:%s, data=%s, segments=%s",
        settings.domain,
        settings.listen_host,
        settings.listen_port,
        settings.data_dir,
        {k: str(v) for k, v in settings.segments.items()},
    )
    try:
        server.start_thread()
        while server.isAlive():
            server.thread.join(timeout=0.5)
    except KeyboardInterrupt:
        logger.info("shutting down DNS server")
    finally:
        resolver.shutdown()
        server.stop()


if __name__ == "__main__":
    main()

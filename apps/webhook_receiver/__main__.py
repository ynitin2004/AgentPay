"""``uv run python -m apps.webhook_receiver`` from the repository root (ADR-188).

Settings: ``WEBHOOK_RECEIVER_BIND`` (IP address, default ``127.0.0.1``),
``WEBHOOK_RECEIVER_PORT`` (default 8097), ``WEBHOOK_RECEIVER_ADMIN_TOKEN`` (required, at least
16 printable ASCII characters). Refuses to start (exit 2) when a setting is unusable; the message
names the setting, never its value.
"""

from __future__ import annotations

import os
import sys

from apps.webhook_receiver.app import ReceiverConfigurationError, create_server, load_config

EXIT_CONFIGURATION = 2


def main() -> int:
    try:
        config = load_config(os.environ)
    except ReceiverConfigurationError as exc:
        print(f"webhook receiver: refusing to start: {exc}", file=sys.stderr)
        return EXIT_CONFIGURATION
    server = create_server(config)
    print(f"webhook receiver: listening on {config.bind}:{config.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

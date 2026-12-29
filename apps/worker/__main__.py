"""``uv run python -m apps.worker`` (the janitor), ``uv run python -m apps.worker execution``
(the execution worker, DATA_MODEL §19.10) or ``uv run python -m apps.worker publisher`` (the
outbox publisher, DATA_MODEL §20.6) or ``uv run python -m apps.worker webhooks`` (the webhook
sender, DATA_MODEL §22.7) from the repository root."""

import sys

from apps.worker.main import main, main_execution
from apps.worker.publisher import main_publisher
from apps.worker.webhooks import main_webhooks

_ROLES = {
    "janitor": main,
    "execution": main_execution,
    "publisher": main_publisher,
    "webhooks": main_webhooks,
}

if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] not in _ROLES):
    sys.exit("usage: python -m apps.worker [janitor|execution|publisher|webhooks]")
_ROLES[sys.argv[1] if len(sys.argv) == 2 else "janitor"]()

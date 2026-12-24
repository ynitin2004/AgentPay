"""``uv run python -m apps.worker`` (the janitor) or ``uv run python -m apps.worker execution``
(the execution worker, DATA_MODEL §19.10) from the repository root."""

import sys

from apps.worker.main import main, main_execution

_ROLES = {"janitor": main, "execution": main_execution}

if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] not in _ROLES):
    sys.exit("usage: python -m apps.worker [janitor|execution]")
_ROLES[sys.argv[1] if len(sys.argv) == 2 else "janitor"]()

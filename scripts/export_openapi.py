"""Export the API's OpenAPI document for the web console's generated client (M7-03).

    uv run python -m scripts.export_openapi            # write apps/web/openapi.json
    uv run python -m scripts.export_openapi --check    # exit 1 if the committed file is stale

Builds the FastAPI application in process with ``create_app`` and reads ``app.openapi()``; no
server, database or credential is needed, and nothing is contacted. The route inventory does not
depend on which services are wired in: ``create_app`` registers every route and only their
answers change (fail closed) without services. Settings are built from defaults only, ignoring
``.env``, so the document is the same on every machine. ``/metrics`` is not in the document
because it is registered only by the process entrypoint; the console never calls it.

Run as a module from the repository root so ``apps`` is importable.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app

DEFAULT_OUTPUT = Path("apps/web/openapi.json")


def render_openapi() -> str:
    """The OpenAPI document as stable, LF-terminated JSON text."""
    settings = Settings(_env_file=None, environment="local")  # type: ignore[call-arg]
    document = create_app(settings).openapi()
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare with the committed file instead of writing it; exit 1 if they differ",
    )
    args = parser.parse_args(argv)
    fresh = render_openapi()
    output: Path = args.output
    if args.check:
        committed = output.read_text(encoding="utf-8") if output.exists() else ""
        if committed.replace("\r\n", "\n") != fresh:
            print(
                f"{output} is out of date: run `uv run python -m scripts.export_openapi`, "
                "then `npm run api:types` in apps/web",
                file=sys.stderr,
            )
            return 1
        print(f"{output} matches the API")
        return 0
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(fresh, encoding="utf-8", newline="\n")
    print(f"wrote {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

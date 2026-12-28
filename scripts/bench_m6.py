"""M6 benchmark: the full M6 stack, hot path at several concurrency levels, duplicate storm, grant
contention and outbox drain (task M6-10; docs/BENCHMARK.md run 3).

    uv run python scripts/bench_m6.py [--vus 10,25,50] [--duration 30s] [--fill 2000]
        [--wait-for-backlog-alert SECONDS] [--keep-stack] [--rate-limit [--grant-calls N]]

Starts every service of ``compose.yaml`` plus Prometheus as Compose project ``agentpay-bench-m6``
(``compose.yaml`` + ``load/compose.bench.yaml``, image ``agentpay-api:bench``) on its own host
ports, with ``AGENTPAY_RATE_LIMIT_BACKEND=disabled``: ADR-145 allows one agent 60 creations and
600 reads per minute, so with the limiter on the workload would measure refusals. Then:

1. records the environment (commit, Docker, applied container limits, image, limiter backend,
   PostgreSQL settings, broker settings);
2. seeds one tenant, agent and policy (``scripts/bench_seed.py``; the credential goes only into
   the git-ignored ``load/results/bench.env``);
3. runs ``load/hot_path.js`` at each ``--vus`` level, sampling ``docker stats`` during each
   scenario;
4. runs ``load/contention.js`` (duplicate storm, grant contention) and checks the purchase and
   execution row counts it must produce;
5. outbox drain: stops Redpanda, creates ``--fill`` purchases (``load/outbox_fill.js``), waits up
   to ``--wait-for-backlog-alert`` seconds for ``AgentPayOutboxBacklogCount`` to fire (0: no
   wait), stops the publisher, starts Redpanda, starts the publisher and times the drain from the
   rows' ``published_at``;
6. ``down -v`` and removes the image, unless ``--keep-stack``.

``--rate-limit`` replaces steps 3-5: limiter backend ``redis``, ``load/rate_limit.js`` at each
``--vus`` level (reads and creations, each inside one minute window), then ``--grant-calls``
concurrent grant issues on one purchase, each with the change in the API's limiter counters.

Raw k6 output and summaries go to ``load/results/m6/`` (git-ignored). LOCAL DEVELOPMENT ONLY:
the passwords, pepper and keys below are the fixed local-only literals of ``compose.yaml`` and
the ``Makefile`` (ADR-053), not secrets. No credential or grant token is ever printed.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess  # nosec B404 -- runs docker and this repository's own scripts only
import sys
import threading
import time
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "load" / "results"
RAW = RESULTS / "m6"
PROJECT = "agentpay-bench-m6"
IMAGE = "agentpay-api:bench"
PORTS = {
    "POSTGRES_PUBLISHED_PORT": "15632",
    "REDIS_PUBLISHED_PORT": "16480",
    "REDPANDA_PUBLISHED_PORT": "19292",
    "API_PUBLISHED_PORT": "18180",
    "SIMULATOR_PUBLISHED_PORT": "18190",
    "PROMETHEUS_PUBLISHED_PORT": "19490",
}
SERVICES = [
    "postgres",
    "redis",
    "redpanda",
    "api",
    "worker",
    "merchant-simulator",
    "execution-worker",
    "outbox-publisher",
    "prometheus",
]
# Local-only literals (ADR-053, ADR-060, ADR-124), as exported by the Makefile; not secrets.
LOCAL_ENV = {  # nosec B105
    "AGENTPAY_POSTGRES_MIGRATION_PASSWORD": "agentpay-local-only",
    "AGENTPAY_POSTGRES_APP_PASSWORD": "agentpay-local-only",
    "AGENTPAY_CREDENTIAL_PEPPER": "agentpay-local-only",
    "AGENTPAY_CREDENTIAL_PEPPER_ID": "local",
    "AGENTPAY_GRANT_HASH_KEY": "agentpay-local-only",
    "AGENTPAY_GRANT_HASH_KEY_ID": "local",
    "SIMULATOR_ADMIN_TOKEN": "agentpay-local-only-simulator-admin",
    "AGENTPAY_HUMAN_JWT_ISSUER": "agentpay-local-dev",
    "AGENTPAY_HUMAN_JWT_AUDIENCE": "agentpay-api",
    "AGENTPAY_POSTGRES_HOST": "localhost",
    "AGENTPAY_POSTGRES_PORT": PORTS["POSTGRES_PUBLISHED_PORT"],
    "AGENTPAY_RATE_LIMIT_BACKEND": "disabled",
}
PG_SETTINGS_SQL = (
    # A unit such as 8kB is a multiplier of the setting, so it is printed after a 'x'.
    "SELECT string_agg(name || '=' || setting || coalesce('x' || unit, ''), ' ' ORDER BY name)"
    " FROM pg_settings WHERE name IN ('max_connections', 'shared_buffers', 'work_mem',"
    " 'synchronous_commit', 'fsync', 'wal_level', 'checkpoint_timeout', 'max_wal_size',"
    " 'lock_timeout', 'statement_timeout')"
)
JWT_KEY = ROOT / ".local" / "bench-jwt" / "private.pem"


def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "VIRTUAL_ENV"}
    env.update(PORTS)
    env.update(LOCAL_ENV)
    return env


ENV = _env()


def run(
    argv: list[str],
    *,
    check: bool = True,
    capture: bool = False,
    merge: bool = False,
    stdin: str | None = None,
) -> str:
    """``merge``: stderr joins stdout in the captured text (k6 logs setup errors on stderr).
    ``stdin``: text fed to the process (and its output captured)."""
    capture = capture or merge or stdin is not None
    pipes: dict[str, Any] = {"capture_output": capture}
    if merge:
        pipes = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT}
    result = subprocess.run(  # noqa: S603 -- fixed argv lists built in this file  # nosec B603
        argv, cwd=ROOT, env=ENV, check=False, text=True, input=stdin, **pipes
    )
    if check and result.returncode != 0:
        detail = (result.stderr or "")[-2000:] if capture else ""
        raise SystemExit(f"bench_m6: {argv[:4]} exited {result.returncode}\n{detail}")
    return (result.stdout or "").strip() if capture else ""


def compose(
    *args: str,
    check: bool = True,
    capture: bool = False,
    merge: bool = False,
    stdin: str | None = None,
) -> str:
    base = ["docker", "compose", "-p", PROJECT, "-f", "compose.yaml", "-f"]
    base += ["load/compose.bench.yaml", "--profile", "observability", "--profile", "bench"]
    return run([*base, *args], check=check, capture=capture, merge=merge, stdin=stdin)


def psql(sql: str) -> str:
    return compose(
        "exec",
        "-T",
        "postgres",
        "psql",
        "-U",
        "agentpay",
        "-d",
        "agentpay",
        "-At",
        "-c",
        sql,
        capture=True,
    )


def say(text: str) -> None:
    print(text, flush=True)


def now() -> str:
    return time.strftime("%H:%M:%SZ", time.gmtime())


def prometheus(path: str) -> Any:
    url = f"http://127.0.0.1:{PORTS['PROMETHEUS_PUBLISHED_PORT']}{path}"
    with urllib.request.urlopen(url, timeout=5) as response:  # nosec B310 -- fixed local URL
        return json.load(response)["data"]


def alert_states() -> dict[str, str]:
    try:
        alerts = prometheus("/api/v1/alerts")["alerts"]
    except OSError:
        return {}
    return {a["labels"]["alertname"]: a["state"] for a in alerts}


def _instant(text: str) -> datetime:
    """psql prints timestamptz as ``2026-12-24 12:00:00.123456+00``."""
    value = text.strip()
    if value.endswith(("+00", "-00")):
        value += ":00"
    return datetime.fromisoformat(value)


def unpublished() -> int:
    return int(psql("SELECT count(*) FROM agentpay.outbox_events WHERE published_at IS NULL"))


def k6(script: str, label: str, **variables: str) -> None:
    flags: list[str] = []
    for name, value in variables.items():
        flags += ["-e", f"{name}={value}"]
    say(f"== k6 {label} ({script}) start {now()}")
    out = compose(
        "run",
        "--rm",
        "--no-deps",
        *flags,
        "k6",
        "run",
        "--quiet",
        "--summary-export",
        f"/results/m6/{label}.json",
        f"/load/{script}",
        check=False,
        merge=True,
    )
    (RAW / f"{label}.txt").write_text(out + "\n", encoding="utf-8")
    say(out)
    say(f"== k6 {label} end {now()}")


def sample_stats(label: str, delays: list[float]) -> threading.Thread:
    """``docker stats`` while a k6 run is in progress (CPU % and memory per container)."""

    def sample() -> None:
        started = time.monotonic()
        for delay in delays:
            time.sleep(max(0.0, delay - (time.monotonic() - started)))
            ids = run(
                ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}"],
                capture=True,
            ).split()
            stats = run(
                [
                    "docker",
                    "stats",
                    "--no-stream",
                    "--format",
                    "{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}",
                    *ids,
                ],
                check=False,
                capture=True,
            )
            say(f"-- docker stats {label} t+{delay:.0f}s\n{stats}")

    thread = threading.Thread(target=sample, daemon=True)
    thread.start()
    return thread


def environment() -> None:
    say("== environment")
    say(f"commit {run(['git', 'rev-parse', 'HEAD'], capture=True)}")
    dirty = run(["git", "status", "--short"], capture=True)
    say(f"worktree changes: {len(dirty.splitlines())} paths")
    say(run(["docker", "version", "--format", "engine {{.Server.Version}}"], capture=True))
    say("compose " + run(["docker", "compose", "version", "--short"], capture=True))
    say(
        run(
            [
                "docker",
                "info",
                "--format",
                "cpus={{.NCPU}} mem_bytes={{.MemTotal}} kernel={{.KernelVersion}}",
            ],
            capture=True,
        )
    )
    say(run(["docker", "image", "inspect", IMAGE, "--format", "api image {{.Id}}"], capture=True))
    ids = run(
        ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={PROJECT}"],
        capture=True,
    ).split()
    say("applied limits (memory bytes, NanoCpus; 0 = none):")
    say(
        run(
            [
                "docker",
                "inspect",
                "--format",
                "  {{.Name}} memory={{.HostConfig.Memory}} nano_cpus={{.HostConfig.NanoCpus}}",
                *ids,
            ],
            capture=True,
        )
    )
    others = len(run(["docker", "ps", "-q"], capture=True).split()) - len(ids)
    say(f"containers of other projects running: {others}")
    say(
        "api AGENTPAY_RATE_LIMIT_BACKEND="
        + compose("exec", "-T", "api", "printenv", "AGENTPAY_RATE_LIMIT_BACKEND", capture=True)
    )
    # Alembic keeps its version table in public (migrations/env.py VERSION_TABLE_SCHEMA).
    revision = psql("SELECT version_num FROM public.alembic_version")
    say(f"alembic {revision}")
    pg_settings = psql(PG_SETTINGS_SQL)
    say(f"postgres settings: {pg_settings}")
    version = psql("SHOW server_version")
    say(f"postgres {version}")
    args = run(
        ["docker", "inspect", "--format", "{{json .Args}}", f"{PROJECT}-redpanda-1"], capture=True
    )
    say(f"redpanda args {args}")
    auto = compose(
        "exec",
        "-T",
        "redpanda",
        "rpk",
        "cluster",
        "config",
        "get",
        "auto_create_topics_enabled",
        capture=True,
    )
    say(f"redpanda auto_create_topics_enabled={auto}")
    say(compose("exec", "-T", "redpanda", "rpk", "topic", "list", capture=True))


RATE_LIMIT_FAMILIES = ("agentpay_rate_limited_total", "agentpay_rate_limit_unavailable_total")


def rate_limit_counters() -> dict[str, float]:
    """The API process's limiter counters by label set, read from its ``/metrics``."""
    url = f"http://127.0.0.1:{PORTS['API_PUBLISHED_PORT']}/metrics"
    with urllib.request.urlopen(url, timeout=5) as response:  # nosec B310 -- fixed local URL
        text = response.read().decode("utf-8")
    counters: dict[str, float] = {}
    for line in text.splitlines():
        if line.startswith(RATE_LIMIT_FAMILIES):
            series, value = line.rsplit(" ", 1)
            counters[series] = float(value)
    return counters


def rate_limit_run(script_vars: dict[str, str], label: str) -> None:
    """One ``load/rate_limit.js`` run, then the change in the limiter counters it caused."""
    before = rate_limit_counters()
    k6("rate_limit.js", label, **script_vars)
    after = rate_limit_counters()
    deltas = {s: after[s] - before.get(s, 0.0) for s in after if after[s] != before.get(s, 0.0)}
    say(f"limiter counter changes for {label}: {json.dumps(deltas) if deltas else 'none'}")


def rate_limit_suite(vus_levels: list[str], duration: str, grant_calls: int) -> None:
    """ADR-145 limits under concurrency, limiter backend ``redis`` (``--rate-limit``)."""
    for vus in vus_levels:
        rate_limit_run(
            {
                "AGENTPAY_BENCH_RL_MODE": "hot",
                "AGENTPAY_BENCH_VUS": vus,
                "AGENTPAY_BENCH_DURATION": duration,
            },
            f"rate-limit-vus{vus}",
        )
    rate_limit_run(
        {"AGENTPAY_BENCH_RL_MODE": "grant", "AGENTPAY_BENCH_GRANT_CALLS": str(grant_calls)},
        f"rate-limit-grant{grant_calls}",
    )


def contention() -> None:
    counts = (
        "SELECT (SELECT count(*) FROM agentpay.purchase_requests),"
        " (SELECT count(*) FROM agentpay.execution_attempts)"
    )
    before = [int(x) for x in psql(counts).split("|")]
    k6("contention.js", "contention")
    after = [int(x) for x in psql(counts).split("|")]
    grants = 5
    say(
        f"purchase rows +{after[0] - before[0]} (expected {1 + grants}: 1 storm purchase + "
        f"{grants} setup purchases); execution rows +{after[1] - before[1]} (expected {grants})"
    )
    time.sleep(10)
    by_status = psql(
        "SELECT string_agg(status || '=' || n, ' ') FROM (SELECT status, count(*) AS n"
        " FROM agentpay.execution_attempts GROUP BY status) s"
    )
    say(f"executions by status: {by_status}")


def outbox_drain(fill: int, alert_wait: float) -> None:
    say(f"== outbox drain: stop Redpanda, create {fill} purchases ({now()})")
    compose("stop", "redpanda")
    k6("outbox_fill.js", "outbox-fill", AGENTPAY_BENCH_FILL_PURCHASES=str(fill))
    say(f"unpublished after the fill: {unpublished()}")
    if alert_wait > 0:
        deadline = time.monotonic() + alert_wait
        while time.monotonic() < deadline:
            states = alert_states()
            backlog = {k: v for k, v in states.items() if k.startswith("AgentPayOutboxBacklog")}
            say(f"  {now()} unpublished={unpublished()} alerts={backlog or 'none'}")
            if states.get("AgentPayOutboxBacklogCount") == "firing":
                break
            time.sleep(15)
    compose("stop", "outbox-publisher")
    compose("up", "-d", "--wait", "redpanda")
    rows = unpublished()
    start = psql("SELECT now()")
    say(f"== drain: {rows} unpublished; starting the publisher at {start} (database clock)")
    # --no-deps: `start` would re-run the migrate and redpanda-config one-shots first.
    compose("up", "-d", "--no-deps", "outbox-publisher")
    deadline = time.monotonic() + 600
    while unpublished() > 0 and time.monotonic() < deadline:
        time.sleep(0.5)
    # No traffic runs during the drain, so the rows published since `start` are exactly the
    # `rows` above; their published_at values (database clock, ADR-141 P3) bound the drain.
    # The start instant is a psql variable (:'start'), not text spliced into the SQL.
    span = compose(
        "exec", "-T", "postgres", "psql", "-U", "agentpay", "-d", "agentpay", "-At",
        "-v", f"start={start}", "-f", "-",
        stdin="SELECT min(published_at), max(published_at) FROM agentpay.outbox_events"
        " WHERE published_at >= :'start'::timestamptz;\n",
    )  # fmt: skip
    first_text, last = span.split("|")
    total = (_instant(last) - _instant(start)).total_seconds()
    publishing = (_instant(last) - _instant(first_text)).total_seconds()
    say(
        f"drained {rows} rows: last published_at {last}, {total:.2f} s after the start command"
        f" ({rows / total:.0f} rows/s incl. process start); first row marked {first_text},"
        f" first to last {publishing:.2f} s ({rows / publishing:.0f} rows/s);"
        f" unpublished now {unpublished()}"
    )
    say(f"alerts after the drain: {alert_states() or 'none'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bench_m6", description=__doc__.split("\n\n")[0])
    parser.add_argument("--vus", default="10,25,50")
    parser.add_argument("--duration", default="30s")
    parser.add_argument("--fill", type=int, default=2000)
    parser.add_argument("--wait-for-backlog-alert", type=float, default=0.0)
    parser.add_argument("--keep-stack", action="store_true")
    parser.add_argument(
        "--rate-limit",
        action="store_true",
        help="limiter backend redis; run only load/rate_limit.js at each --vus level and a "
        "concurrent grant-issue burst (--grant-calls)",
    )
    parser.add_argument("--grant-calls", type=int, default=80)
    arguments = parser.parse_args(argv)
    if arguments.rate_limit:
        ENV["AGENTPAY_RATE_LIMIT_BACKEND"] = "redis"
    RAW.mkdir(parents=True, exist_ok=True)
    if not JWT_KEY.exists():
        run(
            [sys.executable, "scripts/dev_jwt.py", "generate-keys", "--dir", ".local/bench-jwt"],
            capture=True,
        )
    try:
        say(f"== up ({now()})")
        compose("up", "-d", "--build", "--wait", *SERVICES)
        environment()
        say("== seed")
        run(
            [
                sys.executable,
                "scripts/bench_seed.py",
                "--api",
                f"http://127.0.0.1:{PORTS['API_PUBLISHED_PORT']}",
                "--private-key",
                str(JWT_KEY),
                "--out",
                str(RESULTS / "bench.env"),
            ]
        )
        if arguments.rate_limit:
            rate_limit_suite(arguments.vus.split(","), arguments.duration, arguments.grant_calls)
            return 0
        seconds = float(arguments.duration.rstrip("s"))
        for vus in arguments.vus.split(","):
            sampler = sample_stats(f"vus{vus}", [seconds / 2, seconds + 5 + seconds / 2])
            k6(
                "hot_path.js",
                f"hot-vus{vus}",
                AGENTPAY_BENCH_VUS=vus,
                AGENTPAY_BENCH_DURATION=arguments.duration,
            )
            sampler.join()
            say(f"unpublished outbox rows after vus{vus}: {unpublished()}")
        contention()
        outbox_drain(arguments.fill, arguments.wait_for_backlog_alert)
    finally:
        if arguments.keep_stack:
            say(f"== stack kept: docker compose -p {PROJECT} ... down -v when done")
        else:
            say(f"== down -v ({now()})")
            compose("down", "-v", "--remove-orphans", check=False)
            run(["docker", "image", "rm", IMAGE], check=False)
            (RESULTS / "bench.env").unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

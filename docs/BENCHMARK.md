# Benchmarks

Every number here was measured by a committed script and is quoted from its output. Nothing is
estimated. No latency target exists yet: run 1 is the baseline later targets are set against
(plan §11). Each run states the commit it measured, so a later change can be compared with it.

## How to run

```sh
make bench
```

Without make (not installed on the development host, MEMORY.md), run the `bench` recipe lines
from the `Makefile` in order with the variables it exports. The target:

1. creates a local human-token key pair under `.local/bench-jwt/` (git-ignored) if absent;
2. starts PostgreSQL, Redis, Redpanda and the API as Compose project `agentpay-bench`
   (`compose.yaml` + `load/compose.bench.yaml`) on host ports 15432, 16380, 19192 and 18080, so
   it never touches the development stack or other projects' containers;
3. migrates the empty database (`alembic upgrade head`);
4. seeds one tenant, one agent and one policy version (`scripts/bench_seed.py`: admin CLI for the
   platform-admin flag and `tenant_admin`, the API for the rest). The agent credential goes only
   into `load/results/bench.env` (git-ignored, mode 0600), which the k6 container reads; it is
   never printed;
5. runs `load/hot_path.js` with k6 from the `grafana/k6` image (ADR-045), inside the project
   network, against `http://api:8000`;
6. `docker compose ... down -v`, whatever the outcome.

`AGENTPAY_BENCH_VUS` (default 10) and `AGENTPAY_BENCH_DURATION` (default `30s`) change the load.

## Workload (`load/hot_path.js`)

Two `constant-vus` scenarios, run one after the other (5 s apart) so their latencies do not mix.
Each VU loops with no think time.

| Scenario | Request | What the server does |
| --- | --- | --- |
| `agents_me` | `GET /v1/agents/me` | Authentication only: parse the credential, keyed-hash check, credential and agent read from PostgreSQL (no cache, API_SPEC §3.2) |
| `purchase_requests` | `POST /v1/purchase-requests` with a fresh `Idempotency-Key` (UUID) per iteration | The M2 path (API_SPEC §6.14): authentication, idempotency record insert, agent re-check, current policy version read, evaluation, purchase request and audit insert, stored response, one commit. **No budget reservation yet** (M3) |

Purchase-request mix, against the seeded policy (INR, per-transaction max 100000, approval
threshold 50000, one allowed merchant): 60 % amounts 1000–49999 (`AUTHORIZE`), 20 %
50001–99999 (`REQUIRE_HUMAN_APPROVAL`), 20 % 200000–299999 (`DENY`,
`AMOUNT_EXCEEDS_TRANSACTION_MAX`). Every decision is a `201`. Checks: status code per endpoint,
and that the returned `decision` matches the amount band.

## Run 1 — M2 baseline, 2026-12-18

| Item | Value |
| --- | --- |
| Commit | `bb74deab4b9548da82d9903126ad01312d361b99` (M2 merged), plus the uncommitted M3-10 benchmark files; no application code differs from that commit |
| Run window | 2026-12-18 09:36:09Z – 09:37:44Z (stack start to teardown) |
| Host | Windows 11 Pro build 26300, Intel Core i7-14700, 16 GiB RAM (16851382272 bytes) |
| Docker | Docker Desktop, engine 29.10.1, Compose v5.8.1, WSL2 kernel 5.15.167.4; Docker reports 28 CPUs and 7.6 GiB (8162811904 bytes) |
| Container limits | Memory only, from `compose.yaml`: postgres 1 GiB, redis 256 MiB, redpanda 1.5 GiB, api 512 MiB; k6 256 MiB (`load/compose.bench.yaml`). **No CPU limits**: every container could use all 28 CPUs |
| API | One uvicorn process (`python -m apps.api.main`), SQLAlchemy default pool (5 + 10 overflow, `pool_pre_ping`), log level INFO (one JSON line per request, as in development), image `agentpay-api:local` built from the commit, `sha256:8dfb8872a6ba7f26cda6c6046f0e76176f1f04f35fa19242d7e2c27bb8bf8fee` |
| PostgreSQL | `postgres:16.14-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`, image defaults (no setting changed), fresh volume, schema at Alembic head `f4472ce48603` |
| Redis | `redis:7.4.12-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe`, settings from `compose.yaml`. Not on either measured path in M2 |
| Broker | Redpanda `v26.3.2@sha256:ba4172f2ca0b196344b96a41e0ce557ddd3fab46523b0724df313ab87886ecdd`, `--smp=1 --memory=1G`, dev-container mode. Running for `/readyz`; not on either measured path in M2 (no outbox until M6) |
| k6 | `grafana/k6:1.7.0@sha256:ae824aa6906ce242156163462367cbcba7065efc2d365969ae41b282f1acc9f5`, same Docker host and network as the API |
| Load | 10 VUs, 30 s per scenario, no think time, no warm-up beyond the seed requests |

### Results

RPS is the request count divided by the 30 s the scenario ran. (k6's own per-tag `/s` figures
divide by the whole 65 s test, so they are about half; see the raw output.)

| Endpoint | Requests | RPS | p50 | p95 | p99 | max | Errors |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /v1/agents/me` | 13132 | ≈ 438 | 22.39 ms | 30.10 ms | 34.73 ms | 61.71 ms | 0.00 % (0 / 13132) |
| `POST /v1/purchase-requests` | 3584 | ≈ 119 | 82.04 ms | 105.79 ms | 119.52 ms | 151.02 ms | 0.00 % (0 / 3584) |

Decisions returned: `AUTHORIZE` 2159, `REQUIRE_HUMAN_APPROVAL` 705, `DENY` 720. All 20300 checks
passed (status codes and expected decision).

### Caveats

- A developer laptop, not the hosted target (one EC2 host, M9). Docker Desktop on Windows runs
  containers in a WSL2 VM; the host was not isolated for the run, and other projects' containers
  (LedgerGuard, about 2.5 GiB) were running on the same Docker host throughout.
- k6 ran on the same machine as the system under test and competed with it for CPU.
- No CPU limits, so the numbers say little about a smaller host. Memory after the run (idle):
  api 76.8 MiB, postgres 63.7 MiB, redis 8.7 MiB, redpanda 253.9 MiB (`docker stats`).
- One run of 30 s per scenario at one concurrency level. No repetition, so no variance is
  reported; treat differences of a few milliseconds between runs as noise until repeated runs
  show otherwise.
- The database starts empty, so tables and indexes are small; the 24-hour idempotency table
  only grows during the run.
- The purchase-request path has no budget reservation yet. M3 adds the bucket `SELECT ... FOR
  UPDATE`; with one agent and one currency every request will contend on one bucket row, so
  rerun this workload after M3 to measure that cost.

### Raw output (k6 end-of-test summary, verbatim)

```text
     scenarios: (100.00%) 2 scenarios, 20 max VUs, 1m35s max duration (incl. graceful stop):
              * agents_me: 10 looping VUs for 30s (exec: agentsMe, gracefulStop: 30s)
              * purchase_requests: 10 looping VUs for 30s (exec: purchaseRequest, startTime: 35s, gracefulStop: 30s)

  █ TOTAL RESULTS

    checks_total.......: 20300   312.033048/s
    checks_succeeded...: 100.00% 20300 out of 20300
    checks_failed......: 0.00%   0 out of 20300

    ✓ agents/me 200
    ✓ purchase-requests 201
    ✓ decision as expected

    CUSTOM
    decisions...............................: 3584   55.089973/s
      { decision:AUTHORIZE }................: 2159   33.186175/s
      { decision:DENY }.....................: 720    11.067182/s
      { decision:REQUIRE_HUMAN_APPROVAL }...: 705    10.836616/s

    HTTP
    http_req_duration.......................: avg=35.83ms min=8.61ms  med=23.69ms p(90)=82.72ms p(95)=88.83ms  p(99)=106.37ms max=151.02ms
      { endpoint:agents_me }................: avg=22.77ms min=8.61ms  med=22.39ms p(90)=28.12ms p(95)=30.1ms   p(99)=34.73ms  max=61.71ms
      { endpoint:purchase_requests }........: avg=83.68ms min=54.68ms med=82.04ms p(90)=97.02ms p(95)=105.79ms p(99)=119.52ms max=151.02ms
      { expected_response:true }............: avg=35.83ms min=8.61ms  med=23.69ms p(90)=82.72ms p(95)=88.83ms  p(99)=106.37ms max=151.02ms
    http_req_failed.........................: 0.00%  0 out of 16716
      { endpoint:agents_me }................: 0.00%  0 out of 13132
      { endpoint:purchase_requests }........: 0.00%  0 out of 3584
    http_reqs...............................: 16716  256.943075/s
      { endpoint:agents_me }................: 13132  201.853103/s
      { endpoint:purchase_requests }........: 3584   55.089973/s

    EXECUTION
    iteration_duration......................: avg=35.91ms min=8.66ms  med=23.76ms p(90)=82.84ms p(95)=88.95ms  p(99)=106.54ms max=151.16ms
    iterations..............................: 16716  256.943075/s
    vus.....................................: 10     min=0          max=10
    vus_max.................................: 20     min=20         max=20

    NETWORK
    data_received...........................: 9.6 MB 147 kB/s
    data_sent...............................: 4.3 MB 67 kB/s
```

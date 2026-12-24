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

### M6 benchmark (`make bench-m6`, run 3 onward)

```sh
make bench-m6            # or: uv run python scripts/bench_m6.py [--vus 10,25,50] [--duration 30s]
                         #       [--fill 2000] [--wait-for-backlog-alert SECONDS] [--keep-stack]
```

`scripts/bench_m6.py` runs these steps:

1. Starts every `compose.yaml` service plus Prometheus as project `agentpay-bench-m6`
   (`compose.yaml` + `load/compose.bench.yaml`, image `agentpay-api:bench`) on host ports
   15632, 16480, 19292, 18180, 18190 and 19490. The rate limiter is set to
   `AGENTPAY_RATE_LIMIT_BACKEND=disabled`.
2. Records the environment: commit, Docker, the applied container limits, image ID, limiter
   backend, PostgreSQL settings and Redpanda arguments.
3. Seeds the stack (`scripts/bench_seed.py`).
4. Runs `load/hot_path.js` at each VU level, sampling `docker stats` during each scenario.
5. Runs `load/contention.js` (duplicate storm and grant contention) and checks the row counts
   those must produce.
6. Times the outbox drain (`load/outbox_fill.js` with Redpanda stopped, then the publisher
   restarted against a healthy broker).
7. Runs `down -v` and removes the image.

Raw k6 output and summaries go to `load/results/m6/` (git-ignored); the credential stays in the
git-ignored `load/results/bench.env`. Since run 3, `make bench` builds `agentpay-api:bench` too,
so neither target replaces the development image `agentpay-api:local`.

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

## Run 2 — M6, 2026-12-24 (task M6-10)

The same `load/hot_path.js`, `scripts/bench_seed.py` and k6 image as run 1, at 10, 25 and 50 VUs,
against the full M6 stack with the outbox publisher running. Each level was a separate k6 run:
`agents_me` for 30 s, a 5 s gap, then `purchase_requests` for 30 s. One extra run at 10 VUs had
the rate limiter on (see Results).

**How it was run.** `make bench` starts only PostgreSQL, Redis, Redpanda and the API, so it was
not used. The run reused the M6-15 live-check stack instead: Compose project `agentpay-m615`,
`compose.yaml` + `infra/compose.demo.yaml` + an overlay that only sets the image tag. It was
started with `docker compose up -d --build --wait` (all services in `compose.yaml` plus
Prometheus). Then:

1. The API was recreated with `AGENTPAY_RATE_LIMIT_BACKEND=disabled`
   (`docker compose up -d --no-deps --wait api`).
2. The stack was seeded with `scripts/bench_seed.py --private-key .local/demo-jwt/private.pem`.
3. k6 ran three times:
   `docker run --rm --network agentpay-m615_default --memory 256m -v ./load:/load:ro --env-file <bench.env> -e AGENTPAY_BENCH_API=http://api:8000 -e AGENTPAY_BENCH_VUS=<10|25|50> -e AGENTPAY_BENCH_DURATION=30s grafana/k6:1.7.0@sha256:ae824aa6… run --summary-export … /load/hot_path.js`.
4. The API was recreated with the default `redis` backend and k6 ran once more at 10 VUs.
5. The stack was torn down with `down -v`.

That orchestration was a scratch shell script and is not committed. The k6 and seed scripts are
committed.

The rate limiter was off for the three measured runs: ADR-145 allows one agent 60 purchase
creations and 600 reads per minute. With it on, almost every request in this workload is a `429`
(extra run below), so the numbers would measure refusals, not the M6 purchase path.

| Item | Value |
| --- | --- |
| Commit | `66b8babcad4f5d8b8185c77bac891db2e559eb06` (m6/events with M6-05, M6-15, the publisher fix), clean worktree |
| Run window | Stack up 11:46:47Z. Benchmark runs 11:56:23Z – 12:01:38Z. Before the benchmark the stack ran the M6-15 live check: 3 demo purchases, a reconciliation drill that altered one other tenant's bucket, and a 6-minute broker stop that drained before the benchmark |
| Host | The same development machine as run 1 (host hardware not re-queried) |
| Docker | Engine 29.10.1, Compose 5.8.1, WSL2 kernel 5.15.167.4; Docker reports 28 CPUs and 8162816000 bytes. LedgerGuard containers were stopped. One container from another Compose project was running on the host |
| Container limits | Memory only (`compose.yaml`): postgres 1 GiB, redis 256 MiB, redpanda 1.5 GiB, api 512 MiB; worker, execution-worker, outbox-publisher, merchant-simulator and prometheus 256 MiB each; k6 256 MiB (`--memory`). **No CPU limits** |
| API | One uvicorn process, SQLAlchemy default pool, log level INFO. Image `agentpay-api:m615` built from the commit, `sha256:16e72f55c972d312b8b2c755951f9d08ffb3b68b16846d91f11dd2b174922b06`. Rate-limit backend `disabled` (measured runs), `redis` (extra run) |
| Path measured | `POST /v1/purchase-requests` is now the M3–M6 path: authentication, idempotency record, policy evaluation, budget reservation on the one agent's INR bucket (`SELECT ... FOR UPDATE`, every request contends on that row), purchase request and audit insert, and the `purchase_request.created` outbox row, all in one commit. `GET /v1/agents/me` is authentication only, as in run 1 |
| PostgreSQL | `postgres:16.14-alpine@sha256:57c72fd2…`, image defaults, schema at Alembic head `083e20abea67`. **Not an empty database**: it held the live-check data above, and the outbox and idempotency tables grew across the three levels |
| Broker | Redpanda `v26.3.2@sha256:ba4172f2…`, `--smp=1 --memory=1G`, dev-container mode, topic auto-creation off. The publisher published during the runs. `outbox_events` unpublished rows were **0** right after each level (totals 2613, 5145, 7601) and 10 s later |
| Also running | Janitor, execution worker (consumer of `agentpay.executions.v1`, idle here: no executions), merchant simulator, Prometheus scraping every 5 s |
| k6 | `grafana/k6:1.7.0@sha256:ae824aa6906ce242156163462367cbcba7065efc2d365969ae41b282f1acc9f5`, same Docker host and network as the API |

### Results

RPS is the request count divided by the 30 s the scenario ran, as in run 1.

| VUs | Endpoint | Requests | RPS | p50 | p95 | p99 | max | Errors |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 10 | `GET /v1/agents/me` | 10791 | ≈ 360 | 26.91 ms | 37.63 ms | 45.5 ms | 98.52 ms | 0.00 % (0 / 10791) |
| 10 | `POST /v1/purchase-requests` | 2594 | ≈ 86 | 127.59 ms | 185.63 ms | 215.53 ms | 282.15 ms | 0.00 % (0 / 2594) |
| 25 | `GET /v1/agents/me` | 9905 | ≈ 330 | 73.44 ms | 104.5 ms | 128.9 ms | 193.75 ms | 0.00 % (0 / 9905) |
| 25 | `POST /v1/purchase-requests` | 2532 | ≈ 84 | 325.74 ms | 426.1 ms | 470.31 ms | 572.31 ms | 0.00 % (0 / 2532) |
| 50 | `GET /v1/agents/me` | 10360 | ≈ 345 | 142.42 ms | 182.91 ms | 206 ms | 267.42 ms | 0.00 % (0 / 10360) |
| 50 | `POST /v1/purchase-requests` | 2456 | ≈ 82 | 649.07 ms | 775.99 ms | 870.62 ms | 1.01 s | 0.00 % (0 / 2456) |

All checks passed at every level (status codes and expected decision): 15979, 14969 and 15272.
Decisions (`AUTHORIZE` / `REQUIRE_HUMAN_APPROVAL` / `DENY`): 1537 / 538 / 519, then
1552 / 472 / 508, then 1446 / 502 / 508.

What the numbers show (observations only, no cause measured):

- Throughput did not rise with concurrency on either endpoint: about 82–86 purchase creations/s
  and 330–360 identity checks/s at all three levels. Latency grew roughly in proportion to VUs,
  so the API was already saturated at 10 VUs.
- `agents_me` takes no lock and flattened as well. So the single bucket row cannot be the only
  limit; the single API process is a candidate. CPU was not sampled during the runs (the
  `docker stats` snapshots were taken after each run, idle), so this run cannot say which.
- Compared with run 1 at 10 VUs, purchase creation went from ≈ 119 to ≈ 86 RPS and p50 from
  82.04 to 127.59 ms; `agents_me` went from ≈ 438 to ≈ 360 RPS and p50 from 22.39 to 26.91 ms.
  The purchase path now does more work (reservation, outbox row), and the database and container
  set differ (see Caveats). The two runs are not a controlled comparison.

**Extra run, rate limiter on (`redis`), 10 VUs.** This shows the ADR-145 effect; it is not a
latency measurement:

- `agents_me`: 1200 × `200` and 9106 refused.
- `purchase_requests`: 60 × `201` and 9723 refused.
- Prometheus `agentpay_rate_limited_total` summed by class matched exactly: 9106 and 9723.
- Refusals were fast (p50 28–29 ms).
- 1200 reads is two 600-request windows: the 30 s scenario spanned a minute boundary.

### Caveats

- Everything in run 1's caveats still applies: a laptop, not the hosted target; k6 on the same
  machine; no CPU limits; one run per level, so no variance; differences of a few ms are noise.
- The rate limiter was disabled for the measured runs. The hosted target requires `redis`, where
  one agent cannot exceed 60 creations per minute. These figures are the server's capacity
  without that limit, not what one agent can get.
- One agent and one currency: every purchase contends on one bucket row. Many agents would
  spread that lock and could behave differently. That was not measured.
- The database was not empty, and the stack had just run failure drills. The bucket the drill
  altered belongs to another tenant and is not on the measured path.
- More containers ran than in run 1 (workers, simulator, Prometheus), but LedgerGuard did not.
  The host load differs from run 1 in both directions.
- No latency target is set from this run (plan §11).

### Raw output (k6 end-of-test summaries, verbatim; the header lines were suppressed with `--quiet`)

10 VUs:

```text
    checks_total.......: 15979   245.50994/s
    checks_succeeded...: 100.00% 15979 out of 15979
    checks_failed......: 0.00%   0 out of 15979
    decisions...............................: 2594   39.85561/s
      { decision:AUTHORIZE }................: 1537   23.615294/s
      { decision:DENY }.....................: 519    7.974195/s
      { decision:REQUIRE_HUMAN_APPROVAL }...: 538    8.266121/s
    http_req_duration.......................: avg=44.76ms  min=12.67ms med=28.21ms  p(90)=126.21ms p(95)=149.53ms p(99)=185.24ms max=282.15ms
      { endpoint:agents_me }................: avg=27.71ms  min=12.67ms med=26.91ms  p(90)=34.75ms  p(95)=37.63ms  p(99)=45.5ms   max=98.52ms
      { endpoint:purchase_requests }........: avg=115.67ms min=17.14ms med=127.59ms p(90)=172.6ms  p(95)=185.63ms p(99)=215.53ms max=282.15ms
    http_req_failed.........................: 0.00%  0 out of 13385
      { endpoint:agents_me }................: 0.00%  0 out of 10791
      { endpoint:purchase_requests }........: 0.00%  0 out of 2594
    http_reqs...............................: 13385  205.654331/s
      { endpoint:agents_me }................: 10791  165.798721/s
      { endpoint:purchase_requests }........: 2594   39.85561/s
```

25 VUs:

```text
    checks_total.......: 14969   229.435197/s
    checks_succeeded...: 100.00% 14969 out of 14969
    checks_failed......: 0.00%   0 out of 14969
    decisions...............................: 2532   38.808866/s
      { decision:AUTHORIZE }................: 1552   23.788057/s
      { decision:DENY }.....................: 508    7.786297/s
      { decision:REQUIRE_HUMAN_APPROVAL }...: 472    7.234512/s
    http_req_duration.......................: avg=120.84ms min=33.9ms  med=77.99ms  p(90)=327.17ms p(95)=368.55ms p(99)=426.92ms max=572.31ms
      { endpoint:agents_me }................: avg=75.7ms   min=33.9ms  med=73.44ms  p(90)=95.87ms  p(95)=104.5ms  p(99)=128.9ms  max=193.75ms
      { endpoint:purchase_requests }........: avg=297.4ms  min=49.36ms med=325.74ms p(90)=398.03ms p(95)=426.1ms  p(99)=470.31ms max=572.31ms
    http_req_failed.........................: 0.00%  0 out of 12437
      { endpoint:agents_me }................: 0.00%  0 out of 9905
      { endpoint:purchase_requests }........: 0.00%  0 out of 2532
    http_reqs...............................: 12437  190.62633/s
      { endpoint:agents_me }................: 9905   151.817464/s
      { endpoint:purchase_requests }........: 2532   38.808866/s
```

50 VUs:

```text
    checks_total.......: 15272   233.298855/s
    checks_succeeded...: 100.00% 15272 out of 15272
    checks_failed......: 0.00%   0 out of 15272
    decisions...............................: 2456   37.518464/s
      { decision:AUTHORIZE }................: 1446   22.089454/s
      { decision:DENY }.....................: 508    7.760334/s
      { decision:REQUIRE_HUMAN_APPROVAL }...: 502    7.668676/s
    http_req_duration.......................: avg=234.86ms min=65.07ms med=147.59ms p(90)=644.32ms p(95)=691.59ms p(99)=774.58ms max=1.01s
      { endpoint:agents_me }................: avg=144.9ms  min=65.07ms med=142.42ms p(90)=170.31ms p(95)=182.91ms p(99)=206ms    max=267.42ms
      { endpoint:purchase_requests }........: avg=614.32ms min=87.42ms med=649.07ms p(90)=737.59ms p(95)=775.99ms p(99)=870.62ms max=1.01s
    http_req_failed.........................: 0.00%  0 out of 12816
      { endpoint:agents_me }................: 0.00%  0 out of 10360
      { endpoint:purchase_requests }........: 0.00%  0 out of 2456
    http_reqs...............................: 12816  195.780391/s
      { endpoint:agents_me }................: 10360  158.261927/s
      { endpoint:purchase_requests }........: 2456   37.518464/s
```

10 VUs, rate limiter on (`redis`):

```text
    checks_total.......: 29872  459.452166/s
    checks_succeeded...: 4.41%  1320 out of 29872
    checks_failed......: 95.58% 28552 out of 29872
    ✗ agents/me 200
      ↳  11% — ✓ 1200 / ✗ 9106
    ✗ purchase-requests 201
      ↳  0% — ✓ 60 / ✗ 9723
    http_req_duration.......................: avg=29.76ms min=5.54ms  med=28.65ms p(90)=38.66ms p(95)=42.3ms  p(99)=56.4ms   max=240.07ms
      { endpoint:agents_me }................: avg=29.02ms min=11.43ms med=28.35ms p(90)=37.36ms p(95)=40.38ms p(99)=49.86ms  max=106.45ms
      { endpoint:purchase_requests }........: avg=30.54ms min=5.54ms  med=29.02ms p(90)=40.02ms p(95)=44.01ms p(99)=67.07ms  max=240.07ms
    http_req_failed.........................: 93.72% 18829 out of 20089
      { endpoint:agents_me }................: 88.35% 9106 out of 10306
      { endpoint:purchase_requests }........: 99.38% 9723 out of 9783
```

## Run 3 — M6, committed script, 2026-12-24 (task M6-10)

Run by `scripts/bench_m6.py --wait-for-backlog-alert 420 --keep-stack` (`make bench-m6` is the
same command without the two flags). The two flags let the outbox-count alert fire during the
drain step and leave the stack up for the M6-12 drills (`docs/OBSERVABILITY.md` §6), which ran
next on the same stack. The stack was then torn down with `down -v` and the image was removed.
Run 2 is unchanged above.

| Item | Value |
| --- | --- |
| Code | Commit `1cd46afcf73c30314676a0faf8221f9c7d0a898a` plus the uncommitted benchmark files of this task (`scripts/bench_m6.py`, `load/contention.js`, `load/outbox_fill.js`, `load/compose.bench.yaml`, the `bench_seed.py` scope change, `Makefile`, this file). No application code differed from the commit |
| Run window | Stack up 12:26:31Z; hot path 12:26:57Z–12:30:18Z; contention 12:30:18Z–12:30:51Z; outbox fill and drain 12:31:02Z–12:36:43Z; drills until 12:44:12Z; teardown 12:44:12Z |
| Docker | Engine 29.10.1, Compose 5.8.1, WSL2 kernel 5.15.167.4; 28 CPUs and 8162816000 bytes reported. **No other project's container was running** |
| Container limits, as applied (`docker inspect`) | postgres 1073741824 B; redpanda 1610612736 B; api 536870912 B; worker, execution-worker, outbox-publisher, merchant-simulator, redis and prometheus 268435456 B each; k6 256 MiB. `NanoCpus=0` on every container: **no CPU limits** |
| API | One uvicorn process. Image `agentpay-api:bench` `sha256:cf060944f368c66e9cfa6f7a3a5a56fe1bfc6723e513cec546a3065803e00ead`. **`AGENTPAY_RATE_LIMIT_BACKEND=disabled`** (read back from the container) |
| PostgreSQL | 16.14, `postgres:16.14-alpine@sha256:57c72fd2…`, image defaults: `max_connections=100`, `shared_buffers=16384×8kB` (128 MB), `work_mem=4096kB`, `synchronous_commit=on`, `fsync=on`, `wal_level=replica`, `checkpoint_timeout=300s`, `max_wal_size=1024MB`, `lock_timeout=0`, `statement_timeout=0`. Fresh volume, Alembic head `083e20abea67` |
| Broker | Redpanda `v26.3.2`, args `--mode=dev-container --smp=1 --memory=1G --reserve-memory=0M --overprovisioned`; `auto_create_topics_enabled=false`; the four ADR-139 topics (3/3/1/1 partitions) |
| Running throughout | The janitor, the execution worker (consumer on), the outbox publisher, the simulator, and Prometheus scraping every 5 s |
| k6 | `grafana/k6:1.7.0@sha256:ae824aa6…`, on the project network |

### Hot path (`load/hot_path.js`, 30 s per scenario)

RPS is the request count divided by 30 s.

| VUs | Endpoint | Requests | RPS | p50 | p95 | p99 | max | Errors |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 10 | `GET /v1/agents/me` | 13526 | ≈ 451 | 21.45 ms | 30.3 ms | 38.06 ms | 66.66 ms | 0.00 % (0 / 13526) |
| 10 | `POST /v1/purchase-requests` | 2543 | ≈ 85 | 123.17 ms | 209.52 ms | 258.32 ms | 342.44 ms | 0.00 % (0 / 2543) |
| 25 | `GET /v1/agents/me` | 10944 | ≈ 365 | 66.98 ms | 92.22 ms | 108.59 ms | 143.63 ms | 0.00 % (0 / 10944) |
| 25 | `POST /v1/purchase-requests` | 2684 | ≈ 89 | 305.1 ms | 407.12 ms | 479.07 ms | 586.45 ms | 0.00 % (0 / 2684) |
| 50 | `GET /v1/agents/me` | 11037 | ≈ 368 | 133.6 ms | 172.1 ms | 198.17 ms | 259.11 ms | 0.00 % (0 / 11037) |
| 50 | `POST /v1/purchase-requests` | 2685 | ≈ 90 | 586.59 ms | 709.8 ms | 804.51 ms | 969.13 ms | 0.00 % (0 / 2685) |

All checks passed (18612, 16312, 16407). The outbox had 0 unpublished rows after each level: the
publisher kept up with about 90 creations/s.

`docker stats` was sampled mid-scenario:
- At +15 s (agents_me): api 136.55 %, 198.72 % and 172.94 % CPU at 10, 25 and 50 VUs;
  postgres 44.23 %, 118.72 % and 93.20 %.
- At +50 s (purchase_requests): api 113.14 %, 112.83 % and 110.70 %; postgres 29.61 %, 26.95 %
  and 27.72 %; publisher 4.02 %, 6.98 % and 7.61 %.
- 100 % is one CPU. Memory peaked at api 106.2 MiB and postgres 137.9 MiB.

**Observations (cause not proven).** As in run 2, throughput did not rise with VUs and latency
grew with them.
- During purchase creation, the API used about 1.1 CPUs at every level while PostgreSQL used
  about 0.3. CPU was not saturated, so the plateau is consistent with a serialisation point.
- That point could be the one budget bucket row every request locks, or the single API process.
  This run does not separate the two.
- Run 2's higher `agents_me` p50 at 10 VUs (26.91 ms against 21.45 ms) coincided with another
  project's container on the host. That container was absent here.

### Duplicate storm and grant contention (`load/contention.js`)

| Workload | Requests | Result | p50 | p95 | p99 | max |
| --- | --- | --- | --- | --- | --- | --- |
| Duplicate storm: 50 VUs × 20, one `Idempotency-Key`, one body | 1000 | **1 first use (201), 999 replays (201, `Idempotency-Replayed: true`)**, 0 `idempotency_in_progress`, 0 other. Database: **+1 purchase** | 329.62 ms | 475.79 ms | 563.14 ms | 662.46 ms |
| Grant contention: 5 grants, 50 VUs each execute every grant once, each with its own key | 250 | **exactly 1 × 202 per grant (5)**, 245 × `409 grant_not_usable`, 0 × 503, 0 other. Database: **+5 executions**, all `SUCCEEDED` | 302.13 ms | 413.91 ms | 454.28 ms | 514.34 ms |

The script checked the purchase rows: +6 (1 storm purchase and 5 setup purchases, as expected).
All 1250 checks passed. k6 counts the 245 `409`s in `http_req_failed` (19.44 %); they are the
expected refusals, not errors.

### Outbox drain (`load/outbox_fill.js`)

**Fill.** With Redpanda stopped, 10 VUs created 2000 purchases in 18.6 s (107.46/s). Latency was
p50 97.25 ms, p95 122.52 ms, p99 134.77 ms. 0 errors; all 2000 checks passed. Unpublished rows:
2000.

**Alert.** `AgentPayOutboxBacklogCount` went `pending` at 12:31:38Z and `firing` at 12:36:28Z,
after 5 minutes above 1000 rows (`AgentPayOutboxBacklogOldestAge` was `pending` by then). See
`docs/OBSERVABILITY.md` §6.

**Drain.** The publisher was stopped, Redpanda was started (healthy), then the publisher was
started again.

| Measure | Value |
| --- | --- |
| Rows drained | 2000, unpublished 0 afterwards. All alerts cleared |
| From the start command to the last `published_at` (script output) | 4.42 s → 453 rows/s. This includes about 2.9 s of `docker compose start`, which also re-ran the `migrate` and `redpanda-config` one-shots, and process start-up |
| Publisher process log `publisher.started` | 12:36:41.479Z |
| First row marked `published_at` | 12:36:41.570Z |
| Last row marked | 12:36:42.964Z |
| First to last mark | **1.39 s → about 1435 rows/s** |

The first and last marks were read with psql on the same stack before teardown, not by the
script. After the run the script was changed to report both spans and to start the publisher
with `up --no-deps`. **That changed drain code has not been run yet.**

### Caveats

- The caveats of runs 1 and 2 apply: a laptop, not the hosted target; k6 on the same machine;
  no CPU limits; one run per level, so no variance.
- The rate limiter was disabled. With it on, one agent gets at most 60 creations and 600 reads
  per minute (run 2's extra run).
- One agent and one currency: every purchase contends on one bucket row.
- The storm and the contention test each ran once. A different interleaving could produce
  `idempotency_in_progress` or `503 purchase_request_busy`; both are counted and were 0 here.
- The drain ran against one broker on the same host, and the rows were small
  (`purchase_request.created`).
- Two earlier attempts at this run were stopped before any number was recorded. One hit a
  script error reading `alembic_version`. The other found that the bench agent lacked the
  `execution:*` scopes. Both were fixed before this run. In the second, the Docker-slot helper
  exited early, so that stack ran for a few minutes without holding a slot.

### Raw output (k6 end-of-test summaries, verbatim excerpts; full files in `load/results/m6/`, git-ignored)

Hot path, 10 VUs:

```text
    checks_succeeded...: 100.00% 18612 out of 18612
      { decision:AUTHORIZE }................: 1538   23.6396/s
      { decision:DENY }.....................: 506    7.777398/s
      { decision:REQUIRE_HUMAN_APPROVAL }...: 499    7.669805/s
      { endpoint:agents_me }................: avg=22.11ms  min=8.75ms  med=21.45ms  p(90)=27.56ms  p(95)=30.3ms   p(99)=38.06ms  max=66.66ms
      { endpoint:purchase_requests }........: avg=117.91ms min=15.51ms med=123.17ms p(90)=182.67ms p(95)=209.52ms p(99)=258.32ms max=342.44ms
    http_req_failed.........................: 0.00%  0 out of 16069
      { endpoint:agents_me }................: 13526  207.899369/s
      { endpoint:purchase_requests }........: 2543   39.086803/s
```

Hot path, 25 VUs:

```text
    checks_succeeded...: 100.00% 16312 out of 16312
      { decision:AUTHORIZE }................: 1592   24.426743/s
      { decision:DENY }.....................: 538    8.254766/s
      { decision:REQUIRE_HUMAN_APPROVAL }...: 554    8.500261/s
      { endpoint:agents_me }................: avg=68.47ms  min=26.32ms med=66.98ms p(90)=84.32ms  p(95)=92.22ms  p(99)=108.59ms max=143.63ms
      { endpoint:purchase_requests }........: avg=280.14ms min=63.38ms med=305.1ms p(90)=377.48ms p(95)=407.12ms p(99)=479.07ms max=586.45ms
    http_req_failed.........................: 0.00%  0 out of 13628
      { endpoint:agents_me }................: 10944  167.918515/s
      { endpoint:purchase_requests }........: 2684   41.18177/s
```

Hot path, 50 VUs:

```text
    checks_succeeded...: 100.00% 16407 out of 16407
      { decision:AUTHORIZE }................: 1641   25.043061/s
      { decision:DENY }.....................: 519    7.920383/s
      { decision:REQUIRE_HUMAN_APPROVAL }...: 525    8.011948/s
      { endpoint:agents_me }................: avg=135.96ms min=51.43ms med=133.6ms  p(90)=160.85ms p(95)=172.1ms  p(99)=198.17ms max=259.11ms
      { endpoint:purchase_requests }........: avg=563.01ms min=58.38ms med=586.59ms p(90)=680.69ms p(95)=709.8ms  p(99)=804.51ms max=969.13ms
    http_req_failed.........................: 0.00%  0 out of 13722
      { endpoint:agents_me }................: 11037  168.434044/s
      { endpoint:purchase_requests }........: 2685   40.975393/s
```

Duplicate storm and grant contention:

```text
    checks_succeeded...: 100.00% 1250 out of 1250
    execute_responses.................: 250    7.875564/s
      { category:accepted }...........: 5      0.157511/s
      { category:busy }...............: 0      0/s
      { category:not_usable }.........: 245    7.718053/s
      { category:other }..............: 0      0/s
      { grant:0,category:accepted }...: 1      0.031502/s
      { grant:1,category:accepted }...: 1      0.031502/s
      { grant:2,category:accepted }...: 1      0.031502/s
      { grant:3,category:accepted }...: 1      0.031502/s
      { grant:4,category:accepted }...: 1      0.031502/s
    storm_responses...................: 1000   31.502256/s
      { category:first_use }..........: 1      0.031502/s
      { category:in_progress }........: 0      0/s
      { category:other }..............: 0      0/s
      { category:replay }.............: 999    31.470754/s
      { scenario:duplicate_storm }....: avg=331.43ms min=19.21ms med=329.62ms p(90)=429.78ms p(95)=475.79ms p(99)=563.14ms max=662.46ms
      { scenario:grant_contention }...: avg=298.39ms min=78.96ms med=302.13ms p(90)=391.51ms p(95)=413.91ms p(99)=454.28ms max=514.34ms
    http_req_failed...................: 19.44% 245 out of 1260
```

Outbox fill, and the script's own drain lines:

```text
    checks_succeeded...: 100.00% 2000 out of 2000
    http_req_duration..............: avg=92.78ms min=30.95ms med=97.25ms p(90)=116.52ms p(95)=122.52ms p(99)=134.77ms max=178.59ms
    http_req_failed................: 0.00%  0 out of 2000
    http_reqs......................: 2000   107.45878/s
unpublished after the fill: 2000
  12:36:28Z unpublished=2000 alerts={'AgentPayOutboxBacklogOldestAge': 'pending', 'AgentPayOutboxBacklogCount': 'firing'}
== drain: 2000 unpublished; publisher started at 2026-12-24 12:36:38.544973+00 (database clock)
drained 2000 rows, last published_at 2026-12-24 12:36:42.964418+00: 4.42 s after the publisher start, 453 rows/s; unpublished now 0
alerts after the drain: none
```

### Run 3 confirmation (e21daaf)

This run re-checked the drain step after it changed. It used the committed orchestrator unchanged
at commit `e21daaf2aa3c690a3587cd50b1ccd7c7016d6895`, with no uncommitted changes:
`uv run python scripts/bench_m6.py --wait-for-backlog-alert 420`. Stack up 12:52:17Z, teardown
13:02:54Z, `bench_exit=0`. The environment matched run 3: the same limits, limiter `disabled`,
PostgreSQL defaults, `auto_create_topics_enabled=false`, and 0 containers of other projects.

The drain lines the script printed now cover both spans:

```text
== drain: 2000 unpublished; starting the publisher at 2026-12-24 13:02:50.923143+00 (database clock)
drained 2000 rows: last published_at 2026-12-24 13:02:53.625553+00, 2.70 s after the start command (740 rows/s incl. process start); first row marked 2026-12-24 13:02:52.244231+00, first to last 1.38 s (1448 rows/s); unpublished now 0
alerts after the drain: none
```

The 1.38 s first-to-last span (1448 rows/s) matches run 3's manual reading of 1.39 s
(about 1435 rows/s). The start-command span fell from 4.42 s to 2.70 s because `up --no-deps`
no longer re-runs the one-shot services. `AgentPayOutboxBacklogCount` was `firing` at 13:02:38Z.

The other scenarios were in line with run 3:

- **Hot path, requests in 30 s, 0 errors:**

  | VUs | agents/me | p50 | purchases | p50 |
  | --- | --- | --- | --- | --- |
  | 10 | 12760 | 22.95 ms | 3079 | 108.52 ms |
  | 25 | 11300 | 65.05 ms | 2865 | 288.56 ms |
  | 50 | 11544 | 128.2 ms | 2790 | 564.1 ms |

- **Duplicate storm:** 1 first use and 999 replays.
- **Grant contention:** 5 accepted, one per grant, and 245 `not_usable`. Purchases +6 and
  executions +5, all SUCCEEDED.

One figure differs: the fill took longer. It ran at 78.71/s, against 107.46/s in run 3, with
p50 123.23 ms (run 3: 97.25 ms), 0 errors. The fill only creates the backlog to drain, so this
does not affect the drain figures. Each figure comes from a single run, so no variance is known.

Raw output: the k6 summaries are in `load/results/m6/` (git-ignored; this run overwrote run 3's
files there). The full console log was not kept in the repo.

## Rate limiter under concurrency (post-F1)

The security review found finding F1: with Redis healthy, ADR-162's first version (a pool of 4
workers) let concurrent requests get past the limit. The revised ADR-162 fixes it with 64
workers and a wait bounded by a deadline. This run checks that the ADR-145 limits hold exactly
under concurrency with the fix in place.

Run on 2026-12-24 with:

```text
uv run python scripts/bench_m6.py --rate-limit --vus 10,50 --duration 30s --grant-calls 80
```

**Setup**

- **Code:** commit `cac0090e1af4ec69ffc755f0e3cb2afd508e2f48` plus the uncommitted `--rate-limit`
  option of `scripts/bench_m6.py` and the new `load/rate_limit.js`. No application code differed
  from the commit.
- **Stack:** the same as run 3 (limits, PostgreSQL defaults, Redpanda), except that
  `AGENTPAY_RATE_LIMIT_BACKEND=redis`, read back from the API container.
- **Timing:** stack up 13:10:11Z, teardown 13:13:02Z.
- **Other load:** 2 containers of another Compose project were running on the host.

**Method**

- The limiter counts in fixed UTC-minute windows. `setup()` therefore waits until 1.5 s after a
  minute boundary, and each run ends inside that one window.
- Everything uses the one bench agent:
  - Reads and creations ran concurrently, at 10 VUs each and then at 50 VUs each, 30 s per level.
  - Then 80 VUs each issued one `POST /v1/purchase-requests/{id}/authorization` against a single
    purchase (authority_grant class).
- k6 counts every response by category. The script reads the API's `/metrics` before and after
  each run.

**Results**

| Run (window) | Route | Admitted (2xx) | 429 `rate_limited` | 503 `rate_limit_unavailable` | other | `agentpay_rate_limited_total` change | p50 / p95 / p99 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 10 VUs (13:11:01.5Z–13:11:31.5Z) | `GET /v1/agents/me` | **600** | 4622 | 0 | 0 | read: 4622 | 57.53 / 84.22 / 101.88 ms |
| 10 VUs | `POST /v1/purchase-requests` | **60** | 4772 | 0 | 0 | purchase_create: 4772 | 58.86 / 88.26 / 318.42 ms |
| 50 VUs (13:12:01.5Z–13:12:31.7Z) | `GET /v1/agents/me` | **600** | 3968 | 0 | 0 | read: 3968 | 303.36 / 529.46 / 599.17 ms |
| 50 VUs | `POST /v1/purchase-requests` | **60** | 5039 | 0 | 0 | purchase_create: 5039 | 289.71 / 359.48 / 784.59 ms |
| 80 concurrent (13:13:01.5Z–13:13:02.2Z) | `POST .../authorization` | **60** | 20 | 0 | 0 | authority_grant: 20 | 443.97 / 633.53 / 652.35 ms |

**Outcome**

- Every window admitted exactly the ADR-145 limit and refused the rest with 429 `rate_limited`.
- No response was 503 `rate_limit_unavailable`, and `agentpay_rate_limit_unavailable_total` did
  not change.
- Each change in `agentpay_rate_limited_total` equals k6's 429 count for that class.
- k6 counted the grant burst's one setup creation in `http_reqs` (81) and not in the 80
  categorized responses.

**Caveats**

- Each run was done once.
- k6 runs on the same host as the stack.
- Most of the latencies above are for 429 responses, so they are not hot-path latencies.
- k6's `vus` gauge peaked at 17 for the grant burst. That gauge is sampled, so it does not show
  how many of the 80 requests overlapped. The 80 requests completed within 0.7 s.

Raw output (k6 end-of-test summaries, verbatim excerpts). The full files are in
`load/results/m6/rate-limit-*.txt` (git-ignored).

```text
# rate-limit-vus10
      { endpoint:agents_me,category:admitted }...............: 600    13.172658/s
      { endpoint:agents_me,category:other }..................: 0      0/s
      { endpoint:agents_me,category:rate_limited }...........: 4622   101.473376/s
      { endpoint:agents_me,category:unavailable }............: 0      0/s
      { endpoint:purchase_requests,category:admitted }.......: 60     1.317266/s
      { endpoint:purchase_requests,category:other }..........: 0      0/s
      { endpoint:purchase_requests,category:rate_limited }...: 4772   104.766541/s
      { endpoint:purchase_requests,category:unavailable }....: 0      0/s
    http_reqs................................................: 10054  220.72984/s
limiter counter changes for rate-limit-vus10: {"agentpay_rate_limited_total{class=\"purchase_create\",principal_type=\"agent\"}": 4772.0, "agentpay_rate_limited_total{class=\"read\",principal_type=\"agent\"}": 4622.0}
# rate-limit-vus50
      { endpoint:agents_me,category:admitted }...............: 600    10.202202/s
      { endpoint:agents_me,category:other }..................: 0      0/s
      { endpoint:agents_me,category:rate_limited }...........: 3968   67.470565/s
      { endpoint:agents_me,category:unavailable }............: 0      0/s
      { endpoint:purchase_requests,category:admitted }.......: 60     1.02022/s
      { endpoint:purchase_requests,category:other }..........: 0      0/s
      { endpoint:purchase_requests,category:rate_limited }...: 5039   85.681496/s
      { endpoint:purchase_requests,category:unavailable }....: 0      0/s
    http_reqs................................................: 9667   164.374484/s
limiter counter changes for rate-limit-vus50: {"agentpay_rate_limited_total{class=\"purchase_create\",principal_type=\"agent\"}": 5039.0, "agentpay_rate_limited_total{class=\"read\",principal_type=\"agent\"}": 3968.0}
# rate-limit-grant80
      { endpoint:grant_issue,category:admitted }.......: 60     2.063642/s
      { endpoint:grant_issue,category:other }..........: 0      0/s
      { endpoint:grant_issue,category:rate_limited }...: 20     0.687881/s
      { endpoint:grant_issue,category:unavailable }....: 0      0/s
    http_reqs..........................................: 81     2.785917/s
limiter counter changes for rate-limit-grant80: {"agentpay_rate_limited_total{class=\"authority_grant\",principal_type=\"agent\"}": 20.0}
```

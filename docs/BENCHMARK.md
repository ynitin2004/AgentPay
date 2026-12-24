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

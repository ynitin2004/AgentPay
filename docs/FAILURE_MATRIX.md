# FAILURE_MATRIX.md — Failure injection and recovery

Owner: `architect` (rows and expected behaviour); `qa` writes and runs the tests.
Source: plan §10 failure-injection list, plan §6 (outbox, reservations, grants), A17–A21.
Architecture context: `docs/ARCHITECTURE.md` §6–§10.

**Status: skeleton (M0-07).** No test listed here exists yet. "planned: ..." is the intended
file name, not evidence. A row moves to "passing" only when QA has run the test and recorded the
command and result (`AGENTS.md` rule 6). Task M6-08 requires every row to have a passing test
before the `v0.1.0` tag; each row's test is first written in the milestone shown.

Rows that depend on a *Proposed* ADR (049–052 in `DECISIONS.md`) are provisional until the user
accepts or rejects that ADR.

## Invariants referenced

The plan §10 acceptance invariants, numbered here so rows can cite them. (`MEMORY.md` keeps a
shorter list that merges INV-2 and INV-3.)

| ID | Invariant |
| --- | --- |
| INV-1 | `committed_minor + reserved_minor <= limit_minor` for every budget bucket |
| INV-2 | Every active reservation belongs to exactly one purchase request |
| INV-3 | A reservation is committed or released once, never both |
| INV-4 | Every grant is bound to one purchase and cannot create more than one simulator effect |
| INV-5 | The same execution idempotency key returns the same durable execution result |
| INV-6 | Agent credentials never authorize human actions |
| INV-7 | No cross-tenant resource access succeeds |
| INV-8 | Every security-sensitive action creates an audit record |
| INV-9 | Broker delivery may duplicate; business effects do not |

## 1. Plan §10 failure-injection scenarios

Every scenario from the plan list has at least one row. Where the plan names several cases in
one bullet, they are split into separate rows.

| ID | Scenario | Component | Durable before the failure | Expected behaviour | Recovery mechanism | Invariant protected | Milestone | Test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F-01 | PostgreSQL rollback during purchase creation (error or connection loss before `COMMIT`) | API, create-purchase use case | Nothing from this request: idempotency record, purchase, reservation, bucket increment, audit, and outbox are all in the uncommitted transaction | Whole transaction rolls back; bucket counters unchanged; no orphan rows; client gets a retryable problem+json error or a dropped connection | Client retries with the same `Idempotency-Key`; the key was never committed, so the request is processed afresh | INV-1, INV-2, INV-9 | M2 (reservation part M3) | planned: `tests/failure/test_purchase_create_rollback.py` |
| F-02 | Redis unavailable | API rate limiter | All business state in PostgreSQL; rate-limit counters are disposable | Purchase, approval, and reservation correctness unchanged. Sensitive endpoints fail closed with a problem+json error; local development uses the documented fallback; never unbounded execution (ADR-034). Which endpoints count as sensitive: M6-06 | Limiting resumes when Redis returns; nothing to rebuild | INV-1 (correctness never depends on Redis) | M6 | planned: `tests/failure/test_redis_unavailable.py` |
| F-03 | Redpanda unavailable while the API keeps persisting outbox rows | Outbox publisher | Business transactions and their `outbox_events` rows committed | API keeps accepting requests and reserving budget; publisher retries with backoff; backlog count and oldest-age metrics rise. Executions keep moving because dispatch reads PostgreSQL (ADR-051 *Proposed*) | Publisher drains unpublished rows in `created_at` order once the broker returns | INV-9; no lost event | M6 | planned: `tests/failure/test_broker_down_outbox_persists.py` |
| F-04 | Publisher crash after produce (broker ack) and before the `published_at` update | Outbox publisher | Outbox row still unpublished; the broker holds the message | On restart the row is published again with the same `event_id` | Consumers dedupe on `consumer_inbox (consumer_name, event_id)` | INV-9 | M6 | planned: `tests/failure/test_publisher_crash_after_produce.py` |
| F-05 | Consumer crash after DB commit and before offset commit | Consumer base | Inbox row and the consumer's effect committed together | Message is redelivered; inbox insert conflicts; consumer skips the effect and commits the offset | Inbox primary key; `enable.auto.commit=false` | INV-9 | M6 | planned: `tests/failure/test_consumer_crash_before_offset_commit.py` |
| F-06 | Execution worker crash before the simulator call | Execution worker | Execute claim committed: grant `CLAIMED`, purchase `EXECUTING`, `execution_attempts` row, reservation `HELD`; possibly the worker's dispatch claim (TX-A) with a lease | No simulator effect; attempt stays non-terminal; reservation stays `HELD` | Lease expires; janitor sweep makes the attempt dispatchable; a worker re-dispatches the same `execution_id` (ADR-051 *Proposed*). From M6 a redelivered event may also wake a worker | INV-3, INV-4, INV-5 | M5 | planned: `tests/failure/test_worker_crash_before_simulator_call.py` |
| F-07 | Execution worker crash after simulator success and before result persistence | Execution worker, merchant simulator | PostgreSQL as in F-06; the simulator has durably stored the result for this `execution_id` | Re-dispatch sends the same `execution_id`; the simulator returns the stored result without a second effect; TX-B settles once: purchase `SUCCEEDED`, reservation `COMMITTED`, bucket moves reserved to committed | Simulator dedupe on `execution_id`; TX-B conditional update fenced on attempt state and `attempt_count` | INV-1, INV-3, INV-4, INV-5 | M5 | planned: `tests/failure/test_worker_crash_after_simulator_success.py` |
| F-08 | Simulator timeout | Execution worker | As F-06; the simulator may or may not have executed | Outcome is ambiguous, not a failure. Retry with the same `execution_id`, exponential backoff and jitter; reservation stays `HELD`. If the retry bound is reached without a definitive answer, the attempt is marked needs-reconciliation, the reservation stays `HELD`, and an alert fires (ADR-052 *Proposed*) | Same `execution_id` retry returns the original result if it executed; operator reconciliation otherwise | INV-1, INV-3, INV-4 | M5 | planned: `tests/failure/test_simulator_timeout.py` |
| F-09 | Simulator transient failure (definitive, retryable error) | Execution worker | As F-06 | Bounded retries with the same `execution_id`, exponential backoff and jitter; reservation stays `HELD` while retrying (A19). If the bound is reached and every answer was a definitive "not executed", treat as terminal failure (F-10) | Retry schedule stored on the attempt in PostgreSQL, so a worker restart does not reset it | INV-3, INV-4 | M5 | planned: `tests/failure/test_simulator_transient_failure.py` |
| F-10 | Simulator permanent failure | Execution worker | As F-06 | One transaction: attempt failed, purchase `FAILED`, reservation `HELD → RELEASED`, bucket `reserved_minor -= amount`, grant state per M5-02, audit, outbox | Conditional updates make a repeat settlement a no-op | INV-1, INV-3 | M5 | planned: `tests/failure/test_simulator_permanent_failure.py` |
| F-11 | Grant expiry racing execution | API execute claim, janitor | Grant `ISSUED` with `expires_at` | Exactly one outcome. Claim is `UPDATE ... WHERE status = 'ISSUED' AND expires_at > now`: either the claim wins (a `CLAIMED` grant no longer expires) or expiry wins (claim updates 0 rows and is rejected; janitor marks the grant `EXPIRED`). Clock source for the comparison: M5-02 | Conditional update; both paths lock the purchase request first (ADR-050 *Proposed*) | INV-4 | M5 | planned: `tests/failure/test_grant_expiry_vs_execute.py` |
| F-12 | Grant revocation racing execution | API execute claim, API revoke | Grant `ISSUED` | Revoke is `ISSUED → REVOKED`, claim is `ISSUED → CLAIMED`; exactly one wins. Revoke after a claim fails with a conflict. What revocation does to the purchase and reservation: M5-02 | Conditional update on grant status | INV-3, INV-4 | M5 | planned: `tests/failure/test_grant_revoke_vs_execute.py` |
| F-13 | Policy change while approval is pending | Approval use case | Purchase `PENDING_APPROVAL` with its policy version and snapshot; reservation `HELD`; a newer policy version committed | At approve/deny time the current policy is re-evaluated: now denies → deny and release once; approval requirements changed → fresh approval required; unchanged → approve. Exact rows: M4-02 decision table | Re-evaluation under the purchase-request row lock; release is conditional on `HELD` | INV-3, INV-8 | M4 | planned: `tests/failure/test_policy_change_while_pending.py` |
| F-14 | App restart with pending reservations | API and worker processes | `HELD` reservations, `PENDING_APPROVAL` requests, and bucket counters in PostgreSQL; nothing held in memory | After restart state is unchanged and consistent; overdue pending requests expire and release once; reservations of `EXECUTING` purchases are never expired | Janitor expiry, one conditional transaction per row; reconciliation query (plan §6) returns zero rows | INV-1, INV-2, INV-3 | M3 (reservation expiry), M4 (request expiry) | planned: `tests/failure/test_restart_with_pending_reservations.py` |
| F-15 | App restart with pending outbox messages | Outbox publisher | Unpublished `outbox_events` rows | Publisher drains them after restart; no row lost or skipped | `published_at IS NULL` partial index; `FOR UPDATE SKIP LOCKED` | INV-9 | M6 | planned: `tests/failure/test_restart_with_pending_outbox.py` |

## 2. Additional rows from the architecture

Not in the plan §10 list, but each follows from a step in `docs/ARCHITECTURE.md` §6–§9 where a
process can die between two durable writes.

| ID | Scenario | Component | Durable before the failure | Expected behaviour | Recovery mechanism | Invariant protected | Milestone | Test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| F-16 | Purchase committed, response lost before the client receives it | API | Full request transaction including the stored response | Retry with the same key and payload returns the stored response; no second purchase or reservation | `idempotency_records` unique key (A10) | INV-1, INV-2 | M2 | planned: `tests/failure/test_purchase_response_lost_replay.py` |
| F-17 | Execute claim committed, 202 lost | API | Grant `CLAIMED`, attempt row, stored idempotent response | Retry with the same execution key returns the same `execution_id`; a different key is rejected because the grant is no longer `ISSUED` | Execution idempotency record; grant status | INV-4, INV-5 | M5 | planned: `tests/failure/test_execute_response_lost_replay.py` |
| F-18 | Grant issuance committed, raw grant lost in transit | API | Grant row with hash only; `purchase_request_id` unique | **Undecided.** The raw grant cannot be shown again and a second grant violates uniqueness. See `docs/ARCHITECTURE.md` gap G7 | M5-01 / M5-02 decision | INV-4 | M5 | planned: `tests/failure/test_grant_issue_response_lost.py` |
| F-19 | Worker crash after TX-B commit, before event ack / offset commit | Execution worker | Settled attempt, purchase, reservation, bucket | Redelivery or sweep finds a terminal attempt and does nothing | Conditional update matches 0 rows; inbox | INV-3, INV-9 | M5 (sweep), M6 (broker) | planned: `tests/failure/test_worker_crash_after_settle.py` |
| F-20 | Two workers hold the same attempt (lease expired while the first was slow) | Execution worker | Attempt in flight with `attempt_count = n` | Both may call the simulator with the same `execution_id`; one effect. Only the worker whose fence matches writes TX-B; the other updates 0 rows | Simulator dedupe; fenced TX-B (ADR-051 *Proposed*) | INV-3, INV-4 | M5 | planned: `tests/failure/test_duplicate_dispatch_fenced.py` |
| F-21 | Janitor crash in the middle of an expiry batch | Janitor | Some rows expired and released, others not | Restart processes the rest; already-expired rows are skipped | One transaction per row; conditional `WHERE status = 'HELD'` | INV-1, INV-3 | M3 | planned: `tests/failure/test_janitor_crash_mid_batch.py` |
| F-22 | Request expiry racing an approval or an execute claim | Janitor, approval use case, execute claim | Purchase `PENDING_APPROVAL` or approved, reservation `HELD` | Exactly one wins; the reservation is released at most once and never released after a successful claim | All paths lock the purchase request first (ADR-050 *Proposed*); conditional transitions | INV-3 | M4, M5 | planned: `tests/failure/test_expiry_vs_approval_and_claim.py` |
| F-23 | Consumer crash before its DB commit | Consumer base | Nothing from this message | Inbox row and effect roll back together; redelivery processes it | Offset not yet committed | INV-9 | M6 | planned: `tests/failure/test_consumer_crash_before_db_commit.py` |
| F-24 | Event retries exhausted, sent to DLQ, then replayed | Consumer base, `scripts/replay_dlq.py` | DLQ record with reason and replay metadata | Replay reuses the `event_id`; a consumer that already applied it skips. An execution whose event went to the DLQ still progresses through the PostgreSQL sweep | Inbox dedupe; ADR-051 sweep | INV-9 | M6 | planned: `tests/failure/test_dlq_replay_idempotent.py` |

## 3. Related concurrency cases (plan §10 required concurrency tests)

Listed so each has a recovery and invariant statement beside the failure rows. They live under
`tests/concurrency/`.

| ID | Scenario | Expected behaviour | Mechanism | Invariant | Milestone | Test |
| --- | --- | --- | --- | --- | --- | --- |
| C-1 | Limit ₹1,00,000 (`10000000`); 100 concurrent ₹2,000 (`200000`) requests | Exactly 50 reserve; held + committed never exceeds the limit | Bucket `SELECT ... FOR UPDATE`; check constraint | INV-1 | M3 | planned: `tests/concurrency/test_budget_100_concurrent.py` |
| C-2 | Same idempotency key, same payload, concurrently | One purchase request; equivalent responses | Unique `(tenant_id, agent_id, operation, key)` | INV-2 | M2 | planned: `tests/concurrency/test_idempotency_same_payload.py` |
| C-3 | Same key, different payload | 409 | Stored request hash comparison | INV-2 | M2 | planned: `tests/concurrency/test_idempotency_conflict.py` |
| C-4 | Two concurrent grant consumptions | One `execution_id`, one simulator effect | Conditional claim `ISSUED → CLAIMED` | INV-4 | M5 | planned: `tests/concurrency/test_grant_concurrent_consume.py` |
| C-5 | Concurrent approve/approve and approve/deny | One valid transition; reservation released at most once | Purchase-request row lock; conditional transition | INV-3 | M4 | planned: `tests/concurrency/test_concurrent_approval.py` |
| C-6 | Double commit / double release of one reservation | One transition wins; counters never negative | Conditional `WHERE status = 'HELD'`; `CHECK (reserved_minor >= 0 AND committed_minor >= 0)` | INV-1, INV-3 | M3 | planned: `tests/concurrency/test_reservation_double_settle.py` |

// M6-10 contention workloads, k6 (ADR-045). Run by scripts/bench_m6.py inside the compose
// network; method and results in docs/BENCHMARK.md (run 3).
//
//   duplicate_storm   STORM_VUS VUs each send the same POST /v1/purchase-requests (same
//                     Idempotency-Key, same body) STORM_ITERATIONS times. Expected: exactly one
//                     first use (201 without Idempotency-Replayed); every other answer a replay
//                     (201, Idempotency-Replayed: true) or 409 idempotency_in_progress while the
//                     first use is still uncommitted (API_SPEC §6 "Concurrent first use").
//   grant_contention  setup() creates GRANTS approved purchases and issues one grant each; then
//                     GRANT_VUS VUs each execute grant j on their iteration j, with their own
//                     Idempotency-Key. Expected per grant: exactly one 202; every other answer
//                     409 grant_not_usable (A17), or 503 purchase_request_busy on a lock timeout.
//
// Outcomes are counted per category with a Counter whose tag values are a closed set, so the
// end-of-test summary lists every one. scripts/bench_m6.py checks the database afterwards
// (purchase and execution row counts). The agent credential and the grant tokens are never
// printed; k6 does not log headers or setup data unless --http-debug is given; do not.

import http from 'k6/http';
import { check, fail } from 'k6';
import { Counter } from 'k6/metrics';
import exec from 'k6/execution';

const BASE = __ENV.AGENTPAY_BENCH_API || 'http://api:8000';
const CREDENTIAL = __ENV.AGENTPAY_BENCH_CREDENTIAL;
const STORM_VUS = Number(__ENV.AGENTPAY_BENCH_STORM_VUS || 50);
const STORM_ITERATIONS = Number(__ENV.AGENTPAY_BENCH_STORM_ITERATIONS || 20);
const GRANT_VUS = Number(__ENV.AGENTPAY_BENCH_GRANT_VUS || 50);
const GRANTS = Number(__ENV.AGENTPAY_BENCH_GRANTS || 5);

// The seeded policy (scripts/bench_seed.py): INR, approval threshold 50000, so these amounts
// are AUTHORIZE and the purchase is APPROVED at creation (no human step).
const MERCHANT = 'merchant-bench-demo';
const CURRENCY = 'INR';
const STORM_AMOUNT = 4321;
const GRANT_AMOUNT = 1234;

const STORM_CATEGORIES = ['first_use', 'replay', 'in_progress', 'other'];
const EXECUTE_CATEGORIES = ['accepted', 'not_usable', 'busy', 'other'];

const storm = new Counter('storm_responses');
const execute = new Counter('execute_responses');

const thresholds = {
  'http_req_duration{scenario:duplicate_storm}': [],
  'http_req_duration{scenario:grant_contention}': [],
};
for (const c of STORM_CATEGORIES) thresholds[`storm_responses{category:${c}}`] = [];
for (const c of EXECUTE_CATEGORIES) thresholds[`execute_responses{category:${c}}`] = [];
for (let g = 0; g < GRANTS; g += 1) {
  thresholds[`execute_responses{grant:${g},category:accepted}`] = [];
}

export const options = {
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  setupTimeout: '120s',
  scenarios: {
    duplicate_storm: {
      executor: 'per-vu-iterations',
      exec: 'duplicateStorm',
      vus: STORM_VUS,
      iterations: STORM_ITERATIONS,
      maxDuration: '25s',
    },
    grant_contention: {
      executor: 'per-vu-iterations',
      exec: 'grantContention',
      vus: GRANT_VUS,
      iterations: GRANTS,
      startTime: '30s',
      maxDuration: '60s',
    },
  },
  // No pass/fail thresholds (plan §11): the entries only make the summary list each series.
  thresholds,
};

function headers(extra) {
  return Object.assign(
    { Authorization: `Bearer ${CREDENTIAL}`, 'Content-Type': 'application/json' },
    extra || {},
  );
}

export function setup() {
  if (!CREDENTIAL || !CREDENTIAL.startsWith('agp_')) {
    fail('AGENTPAY_BENCH_CREDENTIAL is not set; run scripts/bench_seed.py first');
  }
  const grants = [];
  for (let g = 0; g < GRANTS; g += 1) {
    const binding = { merchant_id: MERCHANT, amount_minor: GRANT_AMOUNT, currency: CURRENCY };
    const created = http.post(
      `${BASE}/v1/purchase-requests`,
      JSON.stringify(Object.assign({ purpose: 'Synthetic grant-contention purchase' }, binding)),
      { headers: headers({ 'Idempotency-Key': crypto.randomUUID() }) },
    );
    if (created.status !== 201 || created.json('status') !== 'APPROVED') {
      fail(`setup purchase ${g}: status ${created.status}`);
    }
    const issued = http.post(
      `${BASE}/v1/purchase-requests/${created.json('request_id')}/authorization`,
      null,
      { headers: headers() },
    );
    if (issued.status !== 201) fail(`setup grant ${g}: status ${issued.status}`);
    grants.push({ id: issued.json('grant_id'), token: issued.json('grant_token'), binding });
  }
  return { stormKey: crypto.randomUUID(), grants };
}

export function duplicateStorm(data) {
  const body = JSON.stringify({
    merchant_id: MERCHANT,
    amount_minor: STORM_AMOUNT,
    currency: CURRENCY,
    purpose: 'Synthetic duplicate-storm purchase',
  });
  const r = http.post(`${BASE}/v1/purchase-requests`, body, {
    headers: headers({ 'Idempotency-Key': data.stormKey }),
  });
  let category = 'other';
  if (r.status === 201) {
    category = r.headers['Idempotency-Replayed'] === 'true' ? 'replay' : 'first_use';
  } else if (r.status === 409 && r.json('code') === 'idempotency_in_progress') {
    category = 'in_progress';
  }
  storm.add(1, { category });
  check(r, { 'storm: first use, replay or in progress': () => category !== 'other' });
}

export function grantContention(data) {
  const g = exec.vu.iterationInScenario;
  const grant = data.grants[g];
  const r = http.post(
    `${BASE}/v1/authorizations/${grant.id}/execute`,
    JSON.stringify(Object.assign({ grant_token: grant.token }, grant.binding)),
    { headers: headers({ 'Idempotency-Key': crypto.randomUUID() }) },
  );
  let category = 'other';
  if (r.status === 202) category = 'accepted';
  else if (r.status === 409 && r.json('code') === 'grant_not_usable') category = 'not_usable';
  else if (r.status === 503) category = 'busy';
  execute.add(1, { category, grant: String(g) });
  check(r, { 'execute: accepted, not usable or busy': () => category !== 'other' });
}

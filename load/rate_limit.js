// Rate limiter under concurrency, k6 (ADR-145, ADR-162). Run by
// `uv run python scripts/bench_m6.py --rate-limit` with AGENTPAY_RATE_LIMIT_BACKEND=redis; see
// docs/BENCHMARK.md "Rate limiter under concurrency (post-F1)".
//
// The limiter counts per principal in fixed UTC-minute windows, so setup() waits until just
// after a minute boundary and every scenario ends well inside that one window. Then, for the one
// bench agent, the limits must hold exactly whatever the concurrency:
//   mode=hot    agents_me (GET /v1/agents/me, read class, 600/min) and purchase_requests
//               (POST /v1/purchase-requests, purchase_create class, 60/min), concurrently,
//               AGENTPAY_BENCH_VUS VUs each for AGENTPAY_BENCH_DURATION (at most 45 s)
//   mode=grant  AGENTPAY_BENCH_GRANT_CALLS VUs at once, one POST .../authorization each, against
//               one purchase created in setup (authority_grant class, 60/min)
// Every response is counted by category: admitted (2xx), rate_limited (429 rate_limited),
// unavailable (503 rate_limit_unavailable) and other.
//
// AGENTPAY_BENCH_CREDENTIAL arrives through the container environment (load/results/bench.env)
// and is never printed. Grant tokens from the issue calls are not read or logged.

import http from 'k6/http';
import { check, fail, sleep } from 'k6';
import { Counter } from 'k6/metrics';

const BASE = __ENV.AGENTPAY_BENCH_API || 'http://api:8000';
const CREDENTIAL = __ENV.AGENTPAY_BENCH_CREDENTIAL;
const MODE = __ENV.AGENTPAY_BENCH_RL_MODE || 'hot';
const VUS = Number(__ENV.AGENTPAY_BENCH_VUS || 10);
const DURATION = __ENV.AGENTPAY_BENCH_DURATION || '30s';
const GRANT_CALLS = Number(__ENV.AGENTPAY_BENCH_GRANT_CALLS || 80);
const MARGIN_SECONDS = 1.5;

if (Number(DURATION.replace('s', '')) > 45) {
  throw new Error('AGENTPAY_BENCH_DURATION must fit inside one minute window (at most 45s)');
}

const responses = new Counter('rl_responses');

const hotScenarios = {
  agents_me: {
    executor: 'constant-vus',
    exec: 'agentsMe',
    vus: VUS,
    duration: DURATION,
    tags: { endpoint: 'agents_me' },
  },
  purchase_requests: {
    executor: 'constant-vus',
    exec: 'purchaseRequest',
    vus: VUS,
    duration: DURATION,
    tags: { endpoint: 'purchase_requests' },
  },
};
const grantScenarios = {
  grant_issue: {
    executor: 'per-vu-iterations',
    exec: 'grantIssue',
    vus: GRANT_CALLS,
    iterations: 1,
    maxDuration: '30s',
    tags: { endpoint: 'grant_issue' },
  },
};
const endpoints = MODE === 'grant' ? ['grant_issue'] : ['agents_me', 'purchase_requests'];
const thresholds = {};
for (const endpoint of endpoints) {
  thresholds[`http_req_duration{endpoint:${endpoint}}`] = [];
  for (const category of ['admitted', 'rate_limited', 'unavailable', 'other']) {
    thresholds[`rl_responses{endpoint:${endpoint},category:${category}}`] = [];
  }
}

export const options = {
  setupTimeout: '90s',
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  scenarios: MODE === 'grant' ? grantScenarios : hotScenarios,
  thresholds,
};

function headers(extra) {
  return Object.assign(
    { Authorization: `Bearer ${CREDENTIAL}`, 'Content-Type': 'application/json' },
    extra || {},
  );
}

function purchase() {
  return http.post(
    `${BASE}/v1/purchase-requests`,
    JSON.stringify({
      merchant_id: 'merchant-bench-demo',
      amount_minor: 1000 + Math.floor(Math.random() * 49000),
      currency: 'INR',
      purpose: 'Synthetic rate-limit purchase',
    }),
    { headers: headers({ 'Idempotency-Key': crypto.randomUUID() }) },
  );
}

function record(endpoint, r) {
  let category = 'other';
  if (r.status >= 200 && r.status < 300) category = 'admitted';
  else if (r.status === 429 && r.json('code') === 'rate_limited') category = 'rate_limited';
  else if (r.status === 503 && r.json('code') === 'rate_limit_unavailable') category = 'unavailable';
  responses.add(1, { endpoint, category });
  check(r, { 'admitted or rate_limited': () => category === 'admitted' || category === 'rate_limited' });
}

export function setup() {
  if (!CREDENTIAL || !CREDENTIAL.startsWith('agp_')) {
    fail('AGENTPAY_BENCH_CREDENTIAL is not set; run scripts/bench_seed.py first');
  }
  const intoMinute = (Date.now() / 1000) % 60;
  sleep(60 - intoMinute + MARGIN_SECONDS);
  const windowStart = new Date().toISOString();
  if (MODE !== 'grant') return { windowStart };
  // One creation from the purchase_create class, then the grant issues in the same window.
  const created = purchase();
  if (created.status !== 201 || created.json('status') !== 'APPROVED') {
    fail(`setup purchase: status ${created.status}`);
  }
  return { windowStart, requestId: created.json('request_id') };
}

export function agentsMe() {
  record('agents_me', http.get(`${BASE}/v1/agents/me`, { headers: headers() }));
}

export function purchaseRequest() {
  record('purchase_requests', purchase());
}

export function grantIssue(data) {
  record(
    'grant_issue',
    http.post(`${BASE}/v1/purchase-requests/${data.requestId}/authorization`, null, {
      headers: headers(),
      responseType: 'text',
    }),
  );
}

export function teardown(data) {
  console.log(`window start ${data.windowStart}, end ${new Date().toISOString()}`);
}

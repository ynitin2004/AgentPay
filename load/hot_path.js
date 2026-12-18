// AgentPay request hot path, k6 (ADR-045). Run by `make bench` inside the compose network;
// see docs/BENCHMARK.md for the method and the recorded results.
//
// Two scenarios, one after the other, so their latencies do not mix:
//   agents_me          GET  /v1/agents/me            authentication only (credential hash + DB read)
//   purchase_requests  POST /v1/purchase-requests    authentication, idempotency record, policy
//                                                    evaluation, request + audit insert, one commit
//
// The amounts depend on the policy that scripts/bench_seed.py creates (INR, max 100000,
// approval threshold 50000, merchant-bench-demo). Keep the two in step.
//
// AGENTPAY_BENCH_CREDENTIAL arrives through the container environment (load/results/bench.env)
// and is never printed. k6 does not log request headers unless --http-debug is given; do not.

import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';

const BASE = __ENV.AGENTPAY_BENCH_API || 'http://api:8000';
const CREDENTIAL = __ENV.AGENTPAY_BENCH_CREDENTIAL;
const VUS = Number(__ENV.AGENTPAY_BENCH_VUS || 10);
const DURATION = __ENV.AGENTPAY_BENCH_DURATION || '30s';
const GAP = '5s';

const decisions = new Counter('decisions');

function seconds(text) {
  return Number(text.replace('s', ''));
}

export const options = {
  discardResponseBodies: false,
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  scenarios: {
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
      startTime: `${seconds(DURATION) + seconds(GAP)}s`,
      tags: { endpoint: 'purchase_requests' },
    },
  },
  // Sub-metrics per scenario so the summary reports each endpoint separately. No latency
  // thresholds: there was no baseline before this run (plan §11).
  thresholds: {
    'http_req_duration{endpoint:agents_me}': [],
    'http_req_duration{endpoint:purchase_requests}': [],
    'http_req_failed{endpoint:agents_me}': [],
    'http_req_failed{endpoint:purchase_requests}': [],
    'http_reqs{endpoint:agents_me}': [],
    'http_reqs{endpoint:purchase_requests}': [],
    'decisions{decision:AUTHORIZE}': [],
    'decisions{decision:REQUIRE_HUMAN_APPROVAL}': [],
    'decisions{decision:DENY}': [],
  },
};

export function setup() {
  if (!CREDENTIAL || !CREDENTIAL.startsWith('agp_')) {
    throw new Error('AGENTPAY_BENCH_CREDENTIAL is not set; run scripts/bench_seed.py first');
  }
}

function headers() {
  return { Authorization: `Bearer ${CREDENTIAL}`, 'Content-Type': 'application/json' };
}

export function agentsMe() {
  const response = http.get(`${BASE}/v1/agents/me`, { headers: headers() });
  check(response, { 'agents/me 200': (r) => r.status === 200 });
}

// 60 % AUTHORIZE (<= threshold), 20 % REQUIRE_HUMAN_APPROVAL (threshold < amount <= max),
// 20 % DENY (> max). Every decision is a 201 (API_SPEC §6.14).
function pick() {
  const roll = Math.random();
  if (roll < 0.6) return { amount: 1000 + Math.floor(Math.random() * 49000), expected: 'AUTHORIZE' };
  if (roll < 0.8) return { amount: 50001 + Math.floor(Math.random() * 49999), expected: 'REQUIRE_HUMAN_APPROVAL' };
  return { amount: 200000 + Math.floor(Math.random() * 100000), expected: 'DENY' };
}

export function purchaseRequest() {
  const { amount, expected } = pick();
  const body = JSON.stringify({
    merchant_id: 'merchant-bench-demo',
    amount_minor: amount,
    currency: 'INR',
    purpose: 'Synthetic benchmark purchase',
  });
  const params = { headers: Object.assign(headers(), { 'Idempotency-Key': crypto.randomUUID() }) };
  const response = http.post(`${BASE}/v1/purchase-requests`, body, params);
  const decision = response.status === 201 ? response.json('decision') : 'none';
  decisions.add(1, { decision: String(decision) });
  check(response, {
    'purchase-requests 201': (r) => r.status === 201,
    'decision as expected': () => decision === expected,
  });
}

// M6-10 outbox drain, fill step, k6 (ADR-045). Run by scripts/bench_m6.py while Redpanda is
// stopped: FILL_PURCHASES purchase creations as fast as FILL_VUS VUs allow, so the same number
// of `purchase_request.created` outbox rows wait unpublished. The drain itself is timed by the
// script from the database (docs/BENCHMARK.md, run 3).

import http from 'k6/http';
import { check } from 'k6';

const BASE = __ENV.AGENTPAY_BENCH_API || 'http://api:8000';
const CREDENTIAL = __ENV.AGENTPAY_BENCH_CREDENTIAL;
const FILL_VUS = Number(__ENV.AGENTPAY_BENCH_FILL_VUS || 10);
const FILL_PURCHASES = Number(__ENV.AGENTPAY_BENCH_FILL_PURCHASES || 2000);

export const options = {
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  scenarios: {
    outbox_fill: {
      executor: 'shared-iterations',
      exec: 'fill',
      vus: FILL_VUS,
      iterations: FILL_PURCHASES,
      maxDuration: '5m',
    },
  },
};

export function setup() {
  if (!CREDENTIAL || !CREDENTIAL.startsWith('agp_')) {
    throw new Error('AGENTPAY_BENCH_CREDENTIAL is not set; run scripts/bench_seed.py first');
  }
}

export function fill() {
  const body = JSON.stringify({
    merchant_id: 'merchant-bench-demo',
    // AUTHORIZE band of the seeded policy; every creation writes one outbox row.
    amount_minor: 1000 + Math.floor(Math.random() * 49000),
    currency: 'INR',
    purpose: 'Synthetic outbox-drain purchase',
  });
  const r = http.post(`${BASE}/v1/purchase-requests`, body, {
    headers: {
      Authorization: `Bearer ${CREDENTIAL}`,
      'Content-Type': 'application/json',
      'Idempotency-Key': crypto.randomUUID(),
    },
  });
  check(r, { 'fill: 201': (x) => x.status === 201 });
}

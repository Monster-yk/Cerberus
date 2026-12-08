// k6 run -e BASE=http://localhost:8081 -e SECRET=$GITHUB_WEBHOOK_SECRET loadtest/webhooks.js
// Simulates GitHub delivering push and pull_request events (signed with
// the webhook secret). Every delivery has a unique ID, so ingest does the
// full verify -> dedupe -> outbox path.
import http from 'k6/http';
import crypto from 'k6/crypto';
import { check } from 'k6';
import { uuidv4 } from 'https://jslib.k6.io/k6-utils/1.4.0/index.js';

const BASE = __ENV.BASE || 'http://localhost:8081';
const SECRET = __ENV.SECRET || 'dev-webhook-secret';

export const options = {
  scenarios: {
    deliveries: { executor: 'ramping-arrival-rate', startRate: 10, timeUnit: '1s', preAllocatedVUs: 50,
      stages: [{ target: 50, duration: '1m' }, { target: 200, duration: '2m' }, { target: 0, duration: '30s' }] },
  },
  thresholds: {
    'http_req_duration{name:webhook}': ['p(95)<250'],
    http_req_failed: ['rate<0.01'],
  },
};

function body(i) {
  const sha = crypto.sha1(`${__VU}-${__ITER}-${i}`, 'hex');
  return JSON.stringify({
    ref: 'refs/heads/main', after: sha, before: '0'.repeat(40),
    repository: { id: 1000 + (__VU % 20), full_name: `loadtest/repo-${__VU % 20}`, default_branch: 'main', private: true },
    installation: { id: 42 }, sender: { login: 'k6' },
  });
}

export default function () {
  const payload = body(0);
  const sig = 'sha256=' + crypto.hmac('sha256', SECRET, payload, 'hex');
  const res = http.post(`${BASE}/webhooks/github`, payload, {
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': uuidv4(), 'X-Hub-Signature-256': sig },
    tags: { name: 'webhook' },
  });
  check(res, { accepted: (r) => r.status === 202 });
}

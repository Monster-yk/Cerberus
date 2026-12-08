// k6 run -e BASE=http://localhost:8080 -e KEY=$CERBERUS_API_KEY loadtest/dashboard.js
// Dashboard users: overview, findings list with filters and search, one
// finding, trend. Uses an API key (read scope).
import http from 'k6/http';
import { check, group, sleep } from 'k6';

const BASE = __ENV.BASE || 'http://localhost:8080';
const H = { headers: __ENV.KEY ? { Authorization: `Bearer ${__ENV.KEY}` } : {} };

export const options = {
  stages: [{ duration: '30s', target: 20 }, { duration: '3m', target: 100 }, { duration: '30s', target: 0 }],
  thresholds: {
    'http_req_duration{name:findings}': ['p(95)<300'],
    'http_req_duration{name:overview}': ['p(95)<200'],
    http_req_failed: ['rate<0.01'],
  },
};

const filters = ['severity=critical,high', 'status=open', 'scanner=sast', 'q=password', 'sort=-severity', ''];

export default function () {
  group('dashboard', () => {
    check(http.get(`${BASE}/v1/dashboard/overview`, { ...H, tags: { name: 'overview' } }), { ok: (r) => r.status === 200 });
    const list = http.get(`${BASE}/v1/findings?limit=50&${filters[__ITER % filters.length]}`, { ...H, tags: { name: 'findings' } });
    check(list, { ok: (r) => r.status === 200 });
    const items = list.json('items') || [];
    if (items.length) {
      http.get(`${BASE}/v1/findings/${items[__ITER % items.length].id}`, { ...H, tags: { name: 'finding' } });
    }
    http.get(`${BASE}/v1/dashboard/trend`, { ...H, tags: { name: 'trend' } });
  });
  sleep(1 + Math.random() * 2); // think time
}

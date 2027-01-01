import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  scenarios: {
    load_test: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '1m', target: 50 },
        { duration: '3m', target: 50 },
        { duration: '30s', target: 0 },
      ],
    },
    spike_test: {
      executor: 'ramping-vus',
      startTime: '5m',
      startVUs: 0,
      stages: [
        { duration: '15s', target: 250 },
        { duration: '1m', target: 250 },
        { duration: '30s', target: 0 },
      ],
    },
    soak_test: {
      executor: 'constant-vus',
      startTime: '7m',
      vus: 30,
      duration: '10m',
    },
  },
  thresholds: {
    http_req_duration: ['p(95)<250'],
    http_req_failed: ['rate<0.05'],
  },
};

const BASE = __ENV.TARGET_URL || 'http://127.0.0.1:8080';

export default function () {
  const res = http.get(`${BASE}/api/echo?q=hello_arix_load_check`);
  check(res, {
    'status is 200': (r) => r.status === 200,
  });
  sleep(0.1);
}

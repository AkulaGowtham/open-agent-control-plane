import http from "k6/http";
import { check } from "k6";

export const options = {
  vus: 10,
  duration: "20s",
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(95)<250"],
  },
};

const BASE_URL = __ENV.BASE_URL || "http://localhost:8000";
const BOOTSTRAP_SECRET = __ENV.BOOTSTRAP_ADMIN_SECRET || "dev-only-bootstrap-secret-change-in-prod";

export function setup() {
  const tokRes = http.post(
    `${BASE_URL}/v1/auth/token`,
    JSON.stringify({ tenant_id: "tenant-k6", subject: "k6-admin", role: "admin" }),
    { headers: { "Content-Type": "application/json", "X-Bootstrap-Secret": BOOTSTRAP_SECRET } }
  );
  const token = tokRes.json("access_token");
  const agentRes = http.post(
    `${BASE_URL}/v1/agents`,
    JSON.stringify({ name: "k6-agent", tenant_id: "tenant-k6", allowed_tools: ["math_eval"] }),
    { headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` } }
  );
  return { token, agentId: agentRes.json("id") };
}

export default function (data) {
  const res = http.post(
    `${BASE_URL}/v1/tools/execute`,
    JSON.stringify({
      agent_id: data.agentId,
      tenant_id: "tenant-k6",
      tool_name: "math_eval",
      arguments: { expression: "21 * 2" },
    }),
    { headers: { "Content-Type": "application/json", Authorization: `Bearer ${data.token}` } }
  );
  check(res, { "status is 200": (r) => r.status === 200 });
}

/**
 * End-to-end security probe against the running compose stack.
 *
 * Verifies, over real HTTPS through the nginx proxy and against real
 * PostgreSQL, the properties that the unit tests only mock:
 *   - session cookie flags
 *   - cross-user isolation (404, not 403)
 *   - anonymous rejection on owned resources
 *   - report publishing lifecycle
 *   - CSRF protection for cookie-authenticated writes
 *   - document upload requires authentication
 *   - WebSocket handshake rejection
 *   - the public Quick Demo stays usable without a session
 *
 * The lab uses a private CA, so TLS verification is disabled for this probe
 * only. No paid API is called: reports are pre-seeded in the database.
 */

import { execFileSync } from "node:child_process";

const BASE = process.env.TD_BASE || "https://localhost";
const PG = ["compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "teamdynamics"];

const results = [];
function check(name, ok, detail) {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
}

function psql(sql) {
  return execFileSync("docker", [...PG, "-v", "ON_ERROR_STOP=1", "-c", sql], {
    encoding: "utf8",
    cwd: process.cwd(),
  });
}

async function req(path, { method = "GET", body, cookie, headers = {} } = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    redirect: "manual",
    headers: {
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...(cookie ? { Cookie: cookie } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* non-JSON (HTML, empty) */
  }
  return { status: res.status, json, text, headers: res.headers };
}

function cookieFrom(res, name) {
  const raw = res.headers.getSetCookie?.() ?? [];
  for (const line of raw) {
    const [pair] = line.split(";");
    const [k, v] = pair.split("=");
    if (k.trim() === name) return { value: v, raw: line };
  }
  return null;
}

const stamp = Date.now().toString(36);
const alice = { email: `alice+${stamp}@teamdynamics.dev`, password: "Passw0rd!demo", name: "Alice" };
const bob = { email: `bob+${stamp}@teamdynamics.dev`, password: "Passw0rd!demo", name: "Bob" };

// ── Registration and cookie flags ────────────────────────────────────
const regA = await req("/api/auth/register", { method: "POST", body: alice });
const regB = await req("/api/auth/register", { method: "POST", body: bob });

check("alice registers", regA.status === 200, `status=${regA.status}`);
check("bob registers", regB.status === 200, `status=${regB.status}`);

const tokenCookie = cookieFrom(regA, "td_token");
const csrfCookie = cookieFrom(regA, "td_csrf");
check("session cookie issued", Boolean(tokenCookie));
check(
  "session cookie is HttpOnly",
  Boolean(tokenCookie && /HttpOnly/i.test(tokenCookie.raw)),
);
check(
  "session cookie is Secure",
  Boolean(tokenCookie && /Secure/i.test(tokenCookie.raw)),
);
check(
  "session cookie is SameSite=Lax",
  Boolean(tokenCookie && /SameSite=Lax/i.test(tokenCookie.raw)),
);
check(
  "CSRF cookie is readable (not HttpOnly)",
  Boolean(csrfCookie && !/HttpOnly/i.test(csrfCookie.raw)),
);

const aliceId = regA.json?.user?.id;
const bobId = regB.json?.user?.id;
check("distinct user ids", Boolean(aliceId && bobId && aliceId !== bobId));

const aliceCookie = `td_token=${tokenCookie?.value}; td_csrf=${csrfCookie?.value}`;
const bobCookie = `td_token=${cookieFrom(regB, "td_token")?.value}; td_csrf=${cookieFrom(regB, "td_csrf")?.value}`;

// ── Seed two owned simulations and one saved report ──────────────────
psql(`
  INSERT INTO simulations (id, user_id, status, current_round, total_rounds, company_name, company_culture, crisis_scenario)
  VALUES
    ('e2e-alice-${stamp}', '${aliceId}', 'completed', 8, 8, 'Alice Co', 'calm', 'outage'),
    ('e2e-bob-${stamp}',   '${bobId}',   'completed', 8, 8, 'Bob Co',   'calm', 'outage')
  ON CONFLICT (id) DO NOTHING;

  INSERT INTO reports (simulation_id, report_json)
  VALUES ('e2e-alice-${stamp}', '{"report_version":2,"executive_summary":"e2e probe"}')
  ON CONFLICT (simulation_id) DO NOTHING;
`);

const aliceSim = `e2e-alice-${stamp}`;
const bobSim = `e2e-bob-${stamp}`;

// ── Cross-user isolation ─────────────────────────────────────────────
const bobReadsAlice = await req(`/api/simulation/${aliceSim}/status`, { cookie: bobCookie });
check("bob cannot read alice's status", bobReadsAlice.status === 404, `status=${bobReadsAlice.status}`);

const bobReplay = await req(`/api/simulation/${aliceSim}/replay`, { cookie: bobCookie });
check("bob cannot replay alice's simulation", bobReplay.status === 404, `status=${bobReplay.status}`);

const bobIntervene = await req(`/api/simulation/${aliceSim}/intervene`, {
  method: "POST",
  cookie: bobCookie,
  headers: { "X-CSRF-Token": cookieFrom(regB, "td_csrf")?.value ?? "" },
  body: {
    type: "custom",
    custom_message: "escalate",
    category: "people",
    target: { kind: "all_team" },
    confirmed: true,
  },
});
check("bob cannot intervene in alice's simulation", bobIntervene.status === 404, `status=${bobIntervene.status}`);

const bobPublish = await req(`/api/simulation/${aliceSim}/publish`, {
  method: "POST",
  cookie: bobCookie,
  headers: { "X-CSRF-Token": cookieFrom(regB, "td_csrf")?.value ?? "" },
});
check("bob cannot publish alice's report", bobPublish.status === 404, `status=${bobPublish.status}`);

// ── Anonymous access ─────────────────────────────────────────────────
const anonStatus = await req(`/api/simulation/${aliceSim}/status`);
check("anonymous status is rejected", anonStatus.status === 401, `status=${anonStatus.status}`);

const anonReport = await req(`/api/simulation/${aliceSim}/report`);
check("anonymous report is rejected while private", anonReport.status === 404, `status=${anonReport.status}`);

const anonIntervene = await req(`/api/simulation/${aliceSim}/intervene`, {
  method: "POST",
  body: {
    type: "custom",
    custom_message: "hello",
    category: "people",
    target: { kind: "all_team" },
    confirmed: true,
  },
});
check("anonymous intervention is rejected", anonIntervene.status === 401, `status=${anonIntervene.status}`);

const anonUpload = await req("/api/document/analyze", { method: "POST" });
check("anonymous document upload is rejected", anonUpload.status === 401, `status=${anonUpload.status}`);

// ── Owner path and publishing lifecycle ──────────────────────────────
const ownerReport = await req(`/api/simulation/${aliceSim}/report`, { cookie: aliceCookie });
check("owner reads own report", ownerReport.status === 200, `status=${ownerReport.status}`);

const publish = await req(`/api/simulation/${aliceSim}/publish`, {
  method: "POST",
  cookie: aliceCookie,
  headers: { "X-CSRF-Token": cookieFrom(regA, "td_csrf")?.value ?? "" },
});
check("owner publishes report", publish.status === 200, `status=${publish.status}`);

const sharedReport = await req(`/api/simulation/${aliceSim}/report`);
check(
  "published report is readable anonymously",
  sharedReport.status === 200 && sharedReport.json?.executive_summary === "e2e probe",
  `status=${sharedReport.status}`,
);

const unpublish = await req(`/api/simulation/${aliceSim}/publish`, {
  method: "DELETE",
  cookie: aliceCookie,
  headers: { "X-CSRF-Token": cookieFrom(regA, "td_csrf")?.value ?? "" },
});
check("owner revokes publication", unpublish.status === 200, `status=${unpublish.status}`);

const afterUnpublish = await req(`/api/simulation/${aliceSim}/report`);
check("report is private again", afterUnpublish.status === 404, `status=${afterUnpublish.status}`);

// ── CSRF ─────────────────────────────────────────────────────────────
const noCsrf = await req(`/api/simulation/${aliceSim}/publish`, {
  method: "POST",
  cookie: aliceCookie,
});
check("cookie write without CSRF header is blocked", noCsrf.status === 403, `status=${noCsrf.status}`);

const badCsrf = await req(`/api/simulation/${aliceSim}/publish`, {
  method: "POST",
  cookie: aliceCookie,
  headers: { "X-CSRF-Token": "definitely-wrong" },
});
check("cookie write with wrong CSRF token is blocked", badCsrf.status === 403, `status=${badCsrf.status}`);

// ── Public Quick Demo ────────────────────────────────────────────────
const demo = await req("/api/simulation/demo", { method: "POST", body: {} });
check("anonymous demo creation works", demo.status === 200, `status=${demo.status}`);
if (demo.json?.id) {
  const demoStatus = await req(`/api/simulation/${demo.json.id}/status`);
  check("anonymous demo status works", demoStatus.status === 200, `status=${demoStatus.status}`);
}

// ── WebSocket authorization ──────────────────────────────────────────
function wsAttempt(url, cookie) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      resolve(outcome);
    };
    let socket;
    try {
      socket = new WebSocket(url);
    } catch (error) {
      finish({ opened: false, detail: String(error) });
      return;
    }
    const timer = setTimeout(() => {
      try {
        socket.close();
      } catch {
        /* ignore */
      }
      finish({ opened: true, detail: "timeout" });
    }, 4000);
    socket.onopen = () => {
      clearTimeout(timer);
      socket.close();
      finish({ opened: true, detail: "opened" });
    };
    socket.onerror = () => {
      clearTimeout(timer);
      finish({ opened: false, detail: "error" });
    };
    socket.onclose = (event) => {
      clearTimeout(timer);
      finish({ opened: false, detail: `close ${event.code} ${event.reason || ""}`.trim() });
    };
  });
}

// Node's WebSocket cannot attach a Cookie header, which is exactly the case
// we want to test: a bare handshake with no credential must be refused.
const wsAnon = await wsAttempt(`wss://localhost/ws/simulation/${aliceSim}`);
check("anonymous WebSocket handshake is refused", wsAnon.opened === false, wsAnon.detail);

const wsMissing = await wsAttempt(`wss://localhost/ws/simulation/does-not-exist-${stamp}`);
check("unknown-simulation WebSocket is refused", wsMissing.opened === false, wsMissing.detail);

const bobToken = cookieFrom(regB, "td_token")?.value ?? "";
const wsBob = await wsAttempt(
  `wss://localhost/ws/simulation/${aliceSim}?token=${encodeURIComponent(bobToken)}`,
);
check("bob's token cannot open alice's socket", wsBob.opened === false, wsBob.detail);

if (demo.json?.id) {
  const wsDemo = await wsAttempt(`wss://localhost/ws/simulation/${demo.json.id}`);
  check("public demo socket opens without a token", wsDemo.opened === true, wsDemo.detail);
}

// ── Summary ──────────────────────────────────────────────────────────
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
if (failed.length) {
  console.log("FAILURES:");
  for (const f of failed) console.log(`  - ${f.name}: ${f.detail}`);
  process.exitCode = 1;
}

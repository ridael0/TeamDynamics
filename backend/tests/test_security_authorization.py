"""Security regression tests for the authorization fixes.

Covers findings F1 (missing ownership checks), F2 (unauthenticated WebSocket),
F3 (token handling/revocation), F4 (database TLS verification) and the CSRF
protection that accompanies cookie-based sessions.

These tests run without a live PostgreSQL: the database accessors are
monkeypatched with in-memory fakes, and the real JWT/authorization code paths
are exercised end to end.
"""

from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from models import database as db
from routers import simulation as simulation_router
from routers import websocket as websocket_router
from services.auth_service import create_access_token
from services.rate_limiter import limiter


# ── Fixtures ──────────────────────────────────────────────────────────

OWNER = "user-owner"
OTHER = "user-other"

OWNED_SIM = {
    "id": "sim-owned",
    "user_id": OWNER,
    "status": "running",
    "total_rounds": 8,
    "company_name": "Northstar",
    "company_culture": "fast",
    "crisis_scenario": "outage",
    "is_public": False,
}
PUBLIC_SIM = {**OWNED_SIM, "id": "sim-public", "is_public": True}
DEMO_SIM = {**OWNED_SIM, "id": "sim-demo", "user_id": None, "total_rounds": 3}

SIMS = {s["id"]: s for s in (OWNED_SIM, PUBLIC_SIM, DEMO_SIM)}


@pytest.fixture(autouse=True)
def _no_rate_limit():
    previous = limiter.enabled
    limiter.enabled = False
    try:
        yield
    finally:
        limiter.enabled = previous


@pytest.fixture(autouse=True)
def _fake_database(monkeypatch):
    """Replace the database accessors used by the authorization layer."""

    async def fake_get_simulation(sim_id: str):
        row = SIMS.get(sim_id)
        return dict(row) if row else None

    async def fake_is_token_revoked(jti: str) -> bool:
        return jti in REVOKED

    async def fake_revoke_token(jti: str, user_id, expires_at):
        REVOKED.add(jti)

    async def fake_set_public(sim_id: str, is_public: bool):
        SIMS[sim_id]["is_public"] = is_public

    monkeypatch.setattr(db, "get_simulation", fake_get_simulation)
    monkeypatch.setattr(db, "is_token_revoked", fake_is_token_revoked)
    monkeypatch.setattr(db, "revoke_token", fake_revoke_token)
    monkeypatch.setattr(db, "set_simulation_public", fake_set_public)


REVOKED: set[str] = set()


def _token(user_id: str, email: str | None = None) -> str:
    return create_access_token({
        "sub": user_id,
        "email": email or f"{user_id}@example.com",
        "role": "user",
    })


def _auth(user_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_token(user_id)}"}


def _client() -> TestClient:
    app = FastAPI()
    app.state.limiter = limiter
    app.include_router(simulation_router.router)
    app.include_router(websocket_router.router)
    return TestClient(app)


@pytest.fixture(autouse=True)
def _reset_state():
    REVOKED.clear()
    SIMS["sim-public"]["is_public"] = True
    SIMS["sim-owned"]["is_public"] = False
    yield


# ── F1: read access ───────────────────────────────────────────────────

def test_status_denied_for_anonymous_caller_on_owned_simulation():
    response = _client().get("/api/simulation/sim-owned/status")
    assert response.status_code in (401, 404)


def test_status_denied_for_a_different_user():
    response = _client().get("/api/simulation/sim-owned/status", headers=_auth(OTHER))
    # 404 rather than 403 so IDs cannot be enumerated
    assert response.status_code == 404


def test_replay_denied_for_a_different_user():
    response = _client().get("/api/simulation/sim-owned/replay", headers=_auth(OTHER))
    assert response.status_code == 404


def test_unknown_simulation_is_not_found():
    response = _client().get("/api/simulation/does-not-exist/status")
    assert response.status_code == 404


# ── F1: mutation access ───────────────────────────────────────────────

def test_intervene_requires_authentication():
    response = _client().post(
        "/api/simulation/sim-owned/intervene",
        json={"type": "custom", "custom_message": "raise salaries", "category": "people", "target": {"kind": "all_team"}, "confirmed": True},
    )
    assert response.status_code == 401


def test_intervene_denied_for_a_different_user():
    response = _client().post(
        "/api/simulation/sim-owned/intervene",
        json={"type": "custom", "custom_message": "raise salaries", "category": "people", "target": {"kind": "all_team"}, "confirmed": True},
        headers=_auth(OTHER),
    )
    assert response.status_code == 404


def test_control_requires_authentication():
    response = _client().post(
        "/api/simulation/sim-owned/control",
        json={"action": "pause"},
    )
    assert response.status_code == 401


def test_intervention_preview_requires_authentication():
    response = _client().post(
        "/api/simulation/sim-owned/interventions/preview",
        json={"type": "custom", "custom_message": "x", "category": "people", "target": {"kind": "all_team"}, "confirmed": True},
    )
    assert response.status_code == 401


def test_compare_requires_authentication():
    response = _client().post(
        "/api/simulation/compare",
        json={"simulation_ids": ["sim-owned", "sim-public"]},
    )
    assert response.status_code == 401


def test_compare_denied_when_any_id_is_not_owned():
    response = _client().post(
        "/api/simulation/compare",
        json={"simulation_ids": ["sim-owned", "sim-demo-not-owned"]},
        headers=_auth(OTHER),
    )
    assert response.status_code == 404


# ── F1: report sharing ────────────────────────────────────────────────

def test_report_denied_when_not_published(monkeypatch):
    async def fake_saved_report(sim_id):
        return json.dumps({"report_version": 2, "executive_summary": "secret"})

    monkeypatch.setattr(db, "get_saved_report", fake_saved_report)

    response = _client().get("/api/simulation/sim-owned/report")
    assert response.status_code == 404


def test_report_allowed_for_owner(monkeypatch):
    async def fake_saved_report(sim_id):
        return json.dumps({"report_version": 2, "executive_summary": "mine"})

    monkeypatch.setattr(db, "get_saved_report", fake_saved_report)

    response = _client().get("/api/simulation/sim-owned/report", headers=_auth(OWNER))
    assert response.status_code == 200
    assert response.json()["executive_summary"] == "mine"


def test_report_allowed_for_anyone_once_published(monkeypatch):
    async def fake_saved_report(sim_id):
        return json.dumps({"report_version": 2, "executive_summary": "shared"})

    monkeypatch.setattr(db, "get_saved_report", fake_saved_report)

    response = _client().get("/api/simulation/sim-public/report")
    assert response.status_code == 200
    assert response.json()["executive_summary"] == "shared"


def test_publish_requires_ownership():
    response = _client().post("/api/simulation/sim-owned/publish", headers=_auth(OTHER))
    assert response.status_code == 404


def test_publish_then_unpublish_toggles_visibility(monkeypatch):
    async def fake_saved_report(sim_id):
        return json.dumps({"report_version": 2, "executive_summary": "x"})

    monkeypatch.setattr(db, "get_saved_report", fake_saved_report)
    client = _client()

    published = client.post("/api/simulation/sim-owned/publish", headers=_auth(OWNER))
    assert published.status_code == 200
    assert published.json()["is_public"] is True
    assert client.get("/api/simulation/sim-owned/report").status_code == 200

    unpublished = client.delete("/api/simulation/sim-owned/publish", headers=_auth(OWNER))
    assert unpublished.status_code == 200
    assert client.get("/api/simulation/sim-owned/report").status_code == 404


# ── Public Quick Demo remains usable ──────────────────────────────────

def test_demo_simulation_stays_public(monkeypatch):
    async def fake_state(sim_id):
        return {
            "id": sim_id,
            "status": "idle",
            "current_round": 0,
            "total_rounds": 3,
            "company": {"name": "Demo Co", "culture": "demo"},
            "agents": [],
            "messages": [],
        }

    monkeypatch.setattr(simulation_router, "get_simulation_state", fake_state)

    response = _client().get("/api/simulation/sim-demo/status")
    assert response.status_code == 200


def test_demo_intervention_allowed_without_login(monkeypatch):
    """The Quick Demo is interactive for anonymous visitors by design."""
    called = {}

    async def fake_process(sim_id, request=None, ws_broadcast=None, **kwargs):
        called["sim_id"] = sim_id
        return {"content": "ok"}

    async def fake_state(sim_id):
        return {
            "id": sim_id,
            "status": "running",
            "current_round": 1,
            "total_rounds": 3,
            "company": {"name": "Demo Co", "culture": "demo"},
            "agents": [],
            "messages": [],
        }

    monkeypatch.setattr(simulation_router, "get_simulation_state", fake_state)
    monkeypatch.setattr(simulation_router, "process_intervention", fake_process)

    response = _client().post(
        "/api/simulation/sim-demo/intervene",
        json={"type": "custom", "custom_message": "hello", "category": "people", "target": {"kind": "all_team"}, "confirmed": True},
    )
    assert response.status_code == 200
    assert called["sim_id"] == "sim-demo"


# ── F2: WebSocket authorization ───────────────────────────────────────

def test_websocket_rejects_anonymous_client_for_owned_simulation():
    with pytest.raises(WebSocketDisconnect):
        with _client().websocket_connect("/ws/simulation/sim-owned"):
            pass


def test_websocket_rejects_other_user():
    token = _token(OTHER)
    with pytest.raises(WebSocketDisconnect):
        with _client().websocket_connect(f"/ws/simulation/sim-owned?token={token}"):
            pass


def test_websocket_rejects_unknown_simulation():
    with pytest.raises(WebSocketDisconnect):
        with _client().websocket_connect("/ws/simulation/nope"):
            pass


def test_websocket_accepts_owner(monkeypatch):
    async def fake_state(sim_id):
        return {
            "id": sim_id,
            "status": "completed",
            "current_round": 8,
            "total_rounds": 8,
            "company": {"name": "Northstar", "culture": "fast"},
            "agents": [],
            "messages": [],
            "mode": "standard",
            "runtime_model": None,
        }

    monkeypatch.setattr(websocket_router, "get_simulation_state", fake_state)
    monkeypatch.setattr(websocket_router, "get_metrics_history", lambda sim_id: [])
    monkeypatch.setattr(websocket_router, "get_public_interventions", lambda state: [])

    token = _token(OWNER)
    with _client().websocket_connect(f"/ws/simulation/sim-owned?token={token}") as ws:
        first = ws.receive_json()
    assert first["type"] == "init"


def test_websocket_accepts_public_demo(monkeypatch):
    async def fake_state(sim_id):
        return {
            "id": sim_id,
            "status": "completed",
            "current_round": 3,
            "total_rounds": 3,
            "company": {"name": "Demo", "culture": "demo"},
            "agents": [],
            "messages": [],
            "mode": "demo",
            "runtime_model": None,
        }

    monkeypatch.setattr(websocket_router, "get_simulation_state", fake_state)
    monkeypatch.setattr(websocket_router, "get_metrics_history", lambda sim_id: [])
    monkeypatch.setattr(websocket_router, "get_public_interventions", lambda state: [])

    with _client().websocket_connect("/ws/simulation/sim-demo") as ws:
        first = ws.receive_json()
    assert first["type"] == "init"


# ── F3: token revocation ──────────────────────────────────────────────

def test_revoked_token_is_rejected(monkeypatch):
    from routers import auth as auth_router

    token = create_access_token({"sub": OWNER, "email": "o@example.com", "role": "user"})
    from services.auth_service import decode_access_token

    jti = decode_access_token(token).jti
    REVOKED.add(jti)

    app = FastAPI()
    app.include_router(auth_router.router)

    response = TestClient(app).get(
        "/api/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 401


def test_tokens_carry_unique_ids():
    from services.auth_service import decode_access_token

    a = decode_access_token(_token(OWNER))
    b = decode_access_token(_token(OWNER))
    assert a.jti and b.jti
    assert a.jti != b.jti
    assert a.exp and a.exp > 0


# ── F4: database TLS verification ─────────────────────────────────────

def test_db_ssl_disabled_when_not_required(monkeypatch):
    monkeypatch.delenv("DB_SSL_CA", raising=False)
    monkeypatch.delenv("DB_SSL_VERIFY", raising=False)
    assert db._build_db_ssl_context(False, {}) is None


def test_db_ssl_verifies_when_requested(monkeypatch):
    import ssl

    monkeypatch.delenv("DB_SSL_CA", raising=False)
    monkeypatch.setenv("DB_SSL_VERIFY", "true")

    ctx = db._build_db_ssl_context(True, {})
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_db_ssl_honours_ca_bundle(monkeypatch):
    """A configured CA must actually be loaded; a bad path must fail loudly."""
    monkeypatch.setenv("DB_SSL_CA", "C:/definitely/not/a/real/ca.pem")

    with pytest.raises(Exception):
        db._build_db_ssl_context(True, {})


def test_db_ssl_legacy_mode_is_unverified_and_warned(monkeypatch):
    import ssl

    monkeypatch.delenv("DB_SSL_CA", raising=False)
    monkeypatch.delenv("DB_SSL_VERIFY", raising=False)

    ctx = db._build_db_ssl_context(True, {})
    assert ctx.verify_mode == ssl.CERT_NONE
    assert ctx.check_hostname is False


# ── CSRF for cookie-authenticated requests ────────────────────────────

def test_csrf_blocks_cookie_auth_without_header():
    """A cookie-authenticated POST without X-CSRF-Token is rejected."""
    import main as main_module

    app = main_module.app
    client = TestClient(app)

    client.cookies.set("td_token", _token(OWNER))
    client.cookies.set("td_csrf", "expected-token")

    response = client.post(
        "/api/simulation/compare",
        json={"simulation_ids": ["sim-owned", "sim-owned"]},
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "CSRF validation failed"


def test_csrf_allows_matching_header():
    import main as main_module

    app = main_module.app
    client = TestClient(app)

    client.cookies.set("td_token", _token(OWNER))
    client.cookies.set("td_csrf", "expected-token")

    response = client.post(
        "/api/simulation/compare",
        json={"simulation_ids": ["sim-owned", "sim-owned"]},
        headers={"X-CSRF-Token": "expected-token"},
    )
    # CSRF passed; the request is then evaluated on its own merits.
    assert response.status_code != 403


def test_bearer_requests_are_exempt_from_csrf():
    import main as main_module

    client = TestClient(main_module.app)
    client.cookies.set("td_token", _token(OWNER))

    response = client.post(
        "/api/simulation/compare",
        json={"simulation_ids": ["sim-owned", "sim-owned"]},
        headers={"Authorization": f"Bearer {_token(OWNER)}"},
    )
    assert response.status_code != 403


# ── Security headers and health surface ───────────────────────────────

def test_security_headers_present():
    import main as main_module

    response = TestClient(main_module.app).get("/healthz")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_healthz_does_not_disclose_internals():
    import main as main_module

    payload = TestClient(main_module.app).get("/healthz").json()
    assert payload == {"status": "ok"}


# ── Logout always clears the session ──────────────────────────────────

def test_logout_clears_cookies_without_a_valid_token():
    """A dead session must still be able to erase its own cookies."""
    import main as main_module

    client = TestClient(main_module.app)
    client.cookies.set("td_token", "not-a-real-token")
    client.cookies.set("td_csrf", "csrf-value")

    response = client.post(
        "/api/auth/logout",
        headers={"X-CSRF-Token": "csrf-value"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "signed_out"
    set_cookie = " ".join(response.headers.get_list("set-cookie"))
    assert "td_token=" in set_cookie
    assert "td_csrf=" in set_cookie


def test_logout_revokes_a_valid_token(monkeypatch):
    from routers import auth as auth_router

    token = create_access_token({"sub": OWNER, "email": "o@example.com", "role": "user"})
    revoked = {}

    async def fake_revoke(token_data):
        revoked["jti"] = token_data.jti

    monkeypatch.setattr(auth_router, "revoke_token", fake_revoke)

    app = FastAPI()
    app.include_router(auth_router.router)

    response = TestClient(app).post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200
    assert "jti" in revoked

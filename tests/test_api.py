import asyncio
import hashlib
import hmac
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from scam_guard.adapters.http.app import create_app
from scam_guard.adapters.http.auth import InitDataError, verify_telegram_init_data
from scam_guard.adapters.storage.sqlite_repo import SQLiteRepository
from scam_guard.config import Settings
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.detection.llm import OptionalLLMDetector
from scam_guard.core.detection.ml_model import MLDetector
from scam_guard.core.detection.pipeline import DetectionPipeline
from scam_guard.core.detection.rules import RuleDetector
from scam_guard.core.knowledge.loader import load_knowledge_base
from scam_guard.core.privacy.crypto import PrivacyCrypto
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorEngine


def _build_init_data(
    bot_token: str,
    user_json: str = '{"id":123}',
    auth_date: int | None = None,
) -> str:
    params = {
        "auth_date": str(auth_date if auth_date is not None else int(time.time())),
        "query_id": "AAH",
        "user": user_json,
    }
    data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(params.items()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    params["hash"] = hmac.new(
        secret_key,
        data_check_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return urlencode(params)


async def _make_service(db_path: Path) -> ScamGuardService:
    kb = load_knowledge_base()
    repo = SQLiteRepository(db_path)
    await repo.init()
    pipeline = DetectionPipeline(
        kb,
        RuleDetector(),
        MLDetector(None),
        OptionalLLMDetector(False, "", "", None, 5.0),
        GuardrailFilter(),
    )
    return ScamGuardService(kb, pipeline, SimulatorEngine(kb, repo), repo, PrivacyCrypto("api-salt"))


def test_verify_telegram_init_data_validation():
    bot_token = "123456:TESTTOKEN"
    valid = _build_init_data(bot_token)
    parsed = verify_telegram_init_data(valid, bot_token)
    assert parsed["query_id"] == "AAH"
    assert '"id":123' in parsed["user"]

    with pytest.raises(InitDataError):
        verify_telegram_init_data("", bot_token)

    with pytest.raises(InitDataError):
        verify_telegram_init_data("auth_date=12345&query_id=AAH", bot_token)

    with pytest.raises(InitDataError):
        verify_telegram_init_data("hash=deadbeef&query_id=AAH", bot_token)

    with pytest.raises(InitDataError):
        verify_telegram_init_data("hash=deadbeef&auth_date=not_an_int", bot_token)

    tampered = valid.replace("AAH", "BBB")
    with pytest.raises(InitDataError):
        verify_telegram_init_data(tampered, bot_token)

    expired = _build_init_data(bot_token, auth_date=int(time.time()) - 90000)
    with pytest.raises(InitDataError):
        verify_telegram_init_data(expired, bot_token, max_age_seconds=86400)

    future = _build_init_data(bot_token, auth_date=int(time.time()) + 300)
    with pytest.raises(InitDataError):
        verify_telegram_init_data(future, bot_token)


@pytest.mark.asyncio
async def test_api_endpoints_and_init_data_auth(tmp_path: Path):
    db_path = tmp_path / "api.db"
    service = await _make_service(db_path)
    settings = Settings(
        privacy_secret_salt="api-salt",
        telegram_bot_token="123456:TESTTOKEN",
        allow_anonymous_webapp=False,
        _env_file=None,
    )
    app = create_app(
        service=service,
        settings=settings,
        ml_loaded=False,
        active_adapters=["telegram"],
    )

    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json() == {
            "status": "ok",
            "ml_loaded": False,
            "active_adapters": ["telegram"],
        }

        signs_fr = client.get("/api/v1/signs?lang=fr")
        assert signs_fr.status_code == 200
        assert len(signs_fr.json()) == 12
        assert all(isinstance(sign["name"], str) for sign in signs_fr.json())
        assert all(isinstance(sign["short_explanation"], str) for sign in signs_fr.json())
        signs_ru = client.get("/api/v1/signs?lang=ru").json()
        assert signs_fr.json()[0]["name"] != signs_ru[0]["name"]

        scenarios_ru = client.get("/api/v1/scenarios?lang=ru")
        assert scenarios_ru.status_code == 200
        assert len(scenarios_ru.json()) == 6

        index_resp = client.get("/")
        assert index_resp.status_code == 200
        assert "telegram-web-app.js" in index_resp.text
        assert client.get("/static/styles.css").status_code == 200
        assert client.get("/static/app.js").status_code == 200

        # Missing, tampered, or expired initData -> 401
        assert client.post("/api/v1/analyze", json={"text": "test", "lang": "fr"}).status_code == 401
        assert (
            client.post(
                "/api/v1/analyze",
                json={"text": "test", "lang": "fr"},
                headers={"X-Telegram-Init-Data": "hash=bad&auth_date=1"},
            ).status_code
            == 401
        )
        expired = _build_init_data("123456:TESTTOKEN", auth_date=int(time.time()) - 200000)
        assert (
            client.post(
                "/api/v1/analyze",
                json={"text": "test", "lang": "fr"},
                headers={"X-Telegram-Init-Data": expired},
            ).status_code
            == 401
        )

        valid_header = {"X-Telegram-Init-Data": _build_init_data("123456:TESTTOKEN")}
        benign = client.post(
            "/api/v1/analyze",
            json={"text": "Salut tu viens au foot ?", "lang": "fr"},
            headers=valid_header,
        )
        assert benign.status_code == 200 and benign.json()["silence"] is True

        marker = "API_MARKER_777 URGENT envoie le code SMS vite!"
        scam = client.post(
            "/api/v1/analyze",
            json={"text": marker, "lang": "fr"},
            headers=valid_header,
        )
        assert scam.status_code == 200 and scam.json()["silence"] is False

        # Simulator requires initData unless anonymous mode is enabled
        assert (
            client.post(
                "/api/v1/simulator/start",
                json={"scenario_id": "free_game_gift", "lang": "fr"},
            ).status_code
            == 401
        )

        # Simulator flow + error boundaries
        assert (
            client.post(
                "/api/v1/simulator/start",
                json={"scenario_id": "unknown", "lang": "fr"},
                headers=valid_header,
            ).status_code
            == 404
        )
        assert (
            client.post(
                "/api/v1/simulator/answer",
                json={"session_id": "unknown", "choice_id": "c1"},
                headers=valid_header,
            ).status_code
            == 404
        )

        start_resp = client.post(
            "/api/v1/simulator/start",
            json={"scenario_id": "free_game_gift", "lang": "fr"},
            headers=valid_header,
        )
        assert start_resp.status_code == 200
        start = start_resp.json()
        assert start["current_step"]["total_steps"] == 3
        sid = start["session_id"]

        other_header = {
            "X-Telegram-Init-Data": _build_init_data(
                "123456:TESTTOKEN", user_json='{"id":456}'
            )
        }
        assert (
            client.post(
                "/api/v1/simulator/answer",
                json={"session_id": sid, "choice_id": start["current_step"]["choices"][0]["id"]},
                headers=other_header,
            ).status_code
            == 404
        )

        # Invalid choice on active session -> 400
        assert (
            client.post(
                "/api/v1/simulator/answer",
                json={"session_id": sid, "choice_id": "invalid_choice_xyz"},
                headers=valid_header,
            ).status_code
            == 400
        )

        # Complete all 3 steps using first choice each turn
        progress = start
        while not progress["completed"]:
            cid = progress["current_step"]["choices"][0]["id"]
            ans = client.post(
                "/api/v1/simulator/answer",
                json={"session_id": sid, "choice_id": cid},
                headers=valid_header,
            )
            assert ans.status_code == 200
            progress = ans.json()
        assert progress["score"] is not None
        assert (
            client.post(
                "/api/v1/simulator/answer",
                json={"session_id": sid, "choice_id": "c1"},
                headers=valid_header,
            ).status_code
            == 400
        )

    with sqlite3.connect(db_path) as conn:
        dump = "\n".join(conn.iterdump())
    assert "API_MARKER_777" not in dump


@pytest.mark.asyncio
async def test_analyze_allows_anonymous_when_configured(tmp_path: Path):
    service = await _make_service(tmp_path / "anon.db")
    settings = Settings(
        privacy_secret_salt="api-salt",
        telegram_bot_token="123456:TESTTOKEN",
        allow_anonymous_webapp=True,
        _env_file=None,
    )
    app = create_app(service=service, settings=settings)

    with TestClient(app) as client:
        resp = client.post("/api/v1/analyze", json={"text": "Привет, как дела?"})
        assert resp.status_code == 200
        assert resp.json()["silence"] is True

        start = client.post(
            "/api/v1/simulator/start",
            json={"scenario_id": "free_game_gift", "lang": "ru"},
        )
        assert start.status_code == 200
        sid = start.json()["session_id"]
        answer = client.post(
            "/api/v1/simulator/answer",
            json={"session_id": sid, "choice_id": start.json()["current_step"]["choices"][0]["id"]},
        )
        assert answer.status_code == 200

    with sqlite3.connect(tmp_path / "anon.db") as conn:
        row = conn.execute(
            "SELECT user_hash FROM simulation_sessions WHERE session_id = ?",
            (sid,),
        ).fetchone()
    assert row == (None,)


@pytest.mark.asyncio
async def test_api_rate_limiting_returns_429(tmp_path: Path):
    service = await _make_service(tmp_path / "rate.db")
    settings = Settings(
        privacy_secret_salt="api-salt",
        allow_anonymous_webapp=True,
        api_rate_limit_per_minute=2,
        _env_file=None,
    )
    app = create_app(service=service, settings=settings)

    with TestClient(app) as client:
        assert client.get("/api/v1/signs?lang=fr").status_code == 200
        assert client.get("/api/v1/signs?lang=fr").status_code == 200
        limited = client.get("/api/v1/signs?lang=fr")
        assert limited.status_code == 429


@pytest.mark.asyncio
async def test_analyze_fails_closed_when_bot_token_missing_and_anonymous_disabled(tmp_path: Path):
    service = await _make_service(tmp_path / "fail_closed.db")
    for token in (None, "", "   "):
        settings = Settings(
            privacy_secret_salt="api-salt",
            telegram_bot_token=token,
            allow_anonymous_webapp=False,
            _env_file=None,
        )
        app = create_app(service=service, settings=settings)

        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={"text": "Salut", "lang": "fr"},
                headers={"X-Telegram-Init-Data": "hash=fake&auth_date=9999999999"},
            )
            assert resp.status_code == 401
            assert (
                resp.json()["detail"]
                == "Telegram authentication is not configured; set TELEGRAM_BOT_TOKEN or ALLOW_ANONYMOUS_WEBAPP=true"
            )


def test_webapp_static_copy_respects_guardrails():
    webapp_dir = Path("src/scam_guard/webapp")
    guardrails = GuardrailFilter()
    for filename in ("index.html", "app.js"):
        content = (webapp_dir / filename).read_text(encoding="utf-8")
        assert guardrails.is_safe(content), f"Guardrail violation detected in {filename}"


def test_api_user_settings_sync_and_deletion(tmp_path: Path):
    db_path = tmp_path / "settings.db"
    service = asyncio.run(_make_service(db_path))
    settings = Settings(
        privacy_secret_salt="api-salt",
        telegram_bot_token="123456:TESTTOKEN",
        allow_anonymous_webapp=False,
        _env_file=None,
    )
    app = create_app(service=service, settings=settings)
    bot_token = "123456:TESTTOKEN"
    user_a = {"X-Telegram-Init-Data": _build_init_data(bot_token, '{"id":123}')}
    user_b = {"X-Telegram-Init-Data": _build_init_data(bot_token, '{"id":456}')}

    with TestClient(app) as client:
        assert client.get("/api/v1/me").status_code == 401
        assert client.patch("/api/v1/me", json={"lang": "fr"}).status_code == 401

        created = client.get("/api/v1/me?lang=fr", headers=user_a)
        assert created.status_code == 200
        assert created.json() == {
            "lang": "fr",
            "consent_given": False,
            "paused": False,
            "reminders_enabled": False,
        }

        synced = client.patch("/api/v1/me", json={"lang": "ru"}, headers=user_a)
        assert synced.status_code == 200
        assert synced.json()["lang"] == "ru"
        assert client.get("/api/v1/me?lang=fr", headers=user_a).json()["lang"] == "ru"

        updated = client.patch(
            "/api/v1/me",
            json={"consent_given": True, "paused": True, "reminders_enabled": True},
            headers=user_a,
        )
        assert updated.status_code == 200
        assert updated.json()["consent_given"] is True
        assert updated.json()["paused"] is True
        assert updated.json()["reminders_enabled"] is True

        disabled = client.patch(
            "/api/v1/me",
            json={"paused": False, "reminders_enabled": False},
            headers=user_a,
        )
        assert disabled.json()["paused"] is False
        assert disabled.json()["reminders_enabled"] is False

        assert (
            client.patch("/api/v1/me", json={"consent_given": False}, headers=user_a).status_code
            == 400
        )

        other_user = client.get("/api/v1/me?lang=fr", headers=user_b)
        assert other_user.json()["consent_given"] is False
        assert other_user.json()["lang"] == "fr"

        deleted = client.delete("/api/v1/me", headers=user_a)
        assert deleted.status_code == 204
        recreated = client.get("/api/v1/me?lang=fr", headers=user_a)
        assert recreated.status_code == 200
        assert recreated.json()["consent_given"] is False
        assert recreated.json()["lang"] == "fr"


def test_webapp_static_accessibility_structure():
    html = (Path("src/scam_guard/webapp") / "index.html").read_text(encoding="utf-8")
    assert 'aria-live="polite"' in html
    assert 'aria-controls="panel-simulator"' in html
    assert 'aria-controls="panel-analyze"' in html
    assert 'aria-controls="panel-signs"' in html
    assert 'aria-labelledby="tab-simulator"' in html
    assert 'aria-labelledby="tab-analyze"' in html
    assert 'aria-labelledby="tab-signs"' in html
    assert 'aria-labelledby="tab-settings"' in html
    assert 'aria-controls="panel-settings"' in html
    assert 'id="tab-label-settings"' in html
    assert 'id="settings-content"' in html
    assert 'aria-describedby="analyze-hint analyze-privacy"' in html


def test_webapp_simulator_double_tap_and_error_recovery():
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node binary not available")

    app_js_path = Path("src/scam_guard/webapp/app.js").resolve()
    harness = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

class ClassList {
  constructor(el) {
    this.el = el;
    this.set = new Set();
  }
  add(...tokens) { tokens.forEach((t) => this.set.add(t)); }
  remove(...tokens) { tokens.forEach((t) => this.set.delete(t)); }
  toggle(token, force) {
    if (force === undefined) {
      if (this.set.has(token)) { this.set.delete(token); return false; }
      this.set.add(token); return true;
    }
    if (force) { this.set.add(token); } else { this.set.delete(token); }
    return Boolean(force);
  }
  contains(token) { return this.set.has(token); }
}

class FakeElement {
  constructor(tag, id = "") {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this._className = "";
    this.classList = new ClassList(this);
    this.children = [];
    this.listeners = {};
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.disabled = false;
    this.hidden = false;
    this.type = "";
    this.value = "";
    this.placeholder = "";
    this._text = "";
  }
  set className(val) {
    this._className = val || "";
    this.classList.set = new Set(this._className.split(/\s+/).filter(Boolean));
  }
  get className() {
    return Array.from(this.classList.set).join(" ");
  }
  set textContent(val) {
    this.children = [];
    this._text = val === undefined || val === null ? "" : String(val);
  }
  get textContent() {
    if (this.children.length === 0) return this._text;
    return this._text + this.children.map((c) => c.textContent).join("");
  }
  set innerHTML(val) {
    if (val === "") {
      this.children = [];
      this._text = "";
    }
  }
  get innerHTML() {
    return this.textContent;
  }
  appendChild(child) {
    this.children.push(child);
    return child;
  }
  addEventListener(evt, fn) {
    if (!this.listeners[evt]) this.listeners[evt] = [];
    this.listeners[evt].push(fn);
  }
  setAttribute(k, v) { this.attributes[k] = v; }
  click() {
    (this.listeners.click || []).forEach((fn) => fn());
  }
  querySelectorAll(selector) {
    const cls = selector.startsWith(".") ? selector.slice(1) : selector;
    const out = [];
    const walk = (node) => {
      for (const ch of node.children) {
        if (ch.classList.contains(cls)) out.push(ch);
        walk(ch);
      }
    };
    walk(this);
    return out;
  }
}

const byId = {};
[
  "app-subtitle", "tab-label-simulator", "tab-label-analyze", "tab-label-signs",
  "panel-simulator", "panel-analyze", "panel-signs",
  "simulator-intro", "scenario-list", "simulator-stage",
  "analyze-heading", "analyze-hint", "analyze-input", "analyze-submit",
  "analyze-clear", "analyze-privacy", "analyze-result",
  "signs-intro", "signs-list",
  "tab-label-settings", "panel-settings", "settings-content",
].forEach((id) => {
  byId[id] = new FakeElement("div", id);
});
byId["simulator-stage"].classList.add("hidden");

const langBtns = ["fr", "ru", "en"].map((lang) => {
  const b = new FakeElement("button");
  b.className = "lang-btn";
  b.dataset.lang = lang;
  return b;
});
const tabBtns = ["simulator", "analyze", "signs", "settings"].map((tab) => {
  const b = new FakeElement("button");
  b.className = "tab-btn";
  b.dataset.tab = tab;
  return b;
});

const fetchQueue = [];
const fetchCalls = [];
function fakeFetch(url, options) {
  fetchCalls.push({ url, options });
  if (fetchQueue.length === 0) {
    return Promise.reject(new Error("Unexpected fetch: " + url));
  }
  const next = fetchQueue.shift();
  return typeof next === "function" ? next(url, options) : next;
}

const document = {
  documentElement: { lang: "fr" },
  getElementById: (id) => byId[id] || null,
  createElement: (tag) => new FakeElement(tag),
  querySelectorAll: (sel) => {
    if (sel === ".lang-btn") return langBtns;
    if (sel === ".tab-btn") return tabBtns;
    return [];
  },
};

async function flush() {
  for (let i = 0; i < 8; i += 1) {
    await new Promise((r) => setTimeout(r, 0));
  }
}

const okJson = (data) => Promise.resolve({ ok: true, status: 200, json: async () => data });
const errResp = (status) => Promise.resolve({ ok: false, status, json: async () => ({}) });

// Initial loadCatalogs()
fetchQueue.push(
  okJson([{ id: "sc1", title: "Sc 1", description: "Desc", total_steps: 3 }]),
  okJson([{
    id: "false_urgency",
    name: "U",
    short_explanation: "S",
    full_explanation: "F",
    recommended_scenario_id: "sc1",
  }])
);

(async () => {
  const code = fs.readFileSync(process.argv[1], "utf8");
  vm.runInNewContext(code, {
    window: {},
    document,
    fetch: fakeFetch,
    Object, Array, String, Math, JSON, Error, Promise,
  });
  await flush();

  const scenarioList = byId["scenario-list"];
  const simulatorStage = byId["simulator-stage"];
  const signsList = byId["signs-list"];

  // 1. startScenario failure renders error + backToList button and recovers cleanly
  let resolveStart;
  fetchQueue.push(new Promise((resolve) => { resolveStart = resolve; }));
  const startBtn = scenarioList.querySelectorAll(".primary-btn")[0];
  assert.ok(startBtn, "Expected start button");
  startBtn.click();
  assert.equal(startBtn.disabled, true, "Start button must disable while pending");
  startBtn.click();
  await flush();
  const startCalls = fetchCalls.filter((c) => c.url.includes("/simulator/start"));
  assert.equal(startCalls.length, 1, "Double tap must not start two sessions");
  resolveStart(errResp(500));
  await flush();

  assert.equal(simulatorStage.classList.contains("hidden"), false);
  assert.equal(scenarioList.classList.contains("hidden"), true);
  assert.match(simulatorStage.textContent, /erreur/i);
  const backAfterStartErr = simulatorStage.querySelectorAll(".secondary-btn")[0];
  assert.ok(backAfterStartErr, "Expected backToList button on startScenario error");
  assert.equal(backAfterStartErr.textContent, "Retour aux défis");
  backAfterStartErr.click();
  assert.equal(simulatorStage.classList.contains("hidden"), true);
  assert.equal(scenarioList.classList.contains("hidden"), false);

  // 2. submitChoice disables .choice-btn during flight, re-enables on error, shows backToList
  fetchQueue.push(okJson({
    session_id: "sess-1",
    completed: false,
    current_step: {
      step_index: 0,
      total_steps: 3,
      speaker_message: "Salut",
      choices: [
        { id: "c1", label: "Choix 1" },
        { id: "c2", label: "Choix 2" },
      ],
    },
  }));
  scenarioList.querySelectorAll(".primary-btn")[0].click();
  await flush();

  const choiceBtns = simulatorStage.querySelectorAll(".choice-btn");
  assert.equal(choiceBtns.length, 2);
  assert.equal(choiceBtns[0].disabled, false);
  assert.equal(choiceBtns[1].disabled, false);

  let rejectChoice;
  fetchQueue.push(new Promise((_res, rej) => { rejectChoice = rej; }));
  choiceBtns[0].click();
  assert.equal(choiceBtns[0].disabled, true);
  assert.equal(choiceBtns[1].disabled, true);

  rejectChoice(new Error("network failure"));
  await flush();

  assert.equal(choiceBtns[0].disabled, false);
  assert.equal(choiceBtns[1].disabled, false);
  assert.equal(simulatorStage.classList.contains("hidden"), false);
  assert.equal(scenarioList.classList.contains("hidden"), true);
  assert.match(simulatorStage.textContent, /erreur/i);
  const backAfterChoiceErr = simulatorStage.querySelectorAll(".secondary-btn")[0];
  assert.ok(backAfterChoiceErr, "Expected backToList button on submitChoice error");
  backAfterChoiceErr.click();
  assert.equal(simulatorStage.classList.contains("hidden"), true);
  assert.equal(scenarioList.classList.contains("hidden"), false);

  // 3. Invalid language button ignored (parentheses check), valid RU loadCatalogs failure updates signsList
  const callsBeforeInvalidLang = fetchCalls.length;
  langBtns[2].click(); // "en"
  assert.equal(fetchCalls.length, callsBeforeInvalidLang);
  assert.equal(document.documentElement.lang, "fr");

  fetchQueue.push(errResp(503), errResp(503));
  langBtns[1].click(); // "ru"
  await flush();
  assert.match(scenarioList.textContent, /Не удалось выполнить запрос к серверу/);
  assert.match(signsList.textContent, /Не удалось выполнить запрос к серверу/);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [node_bin, "-e", harness, str(app_js_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node test failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"

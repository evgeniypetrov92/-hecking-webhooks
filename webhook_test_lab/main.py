import json
import os
import time
import uuid
import hmac
import hashlib
import base64
from datetime import datetime, timezone
from typing import Any, Dict, Optional, List, Tuple
from urllib.parse import urlsplit, urlunsplit

import httpx
import aiosqlite
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

APP_TITLE = "Webhook Test Lab"
DB_PATH = "webhooks.db"

DEFAULT_SIGNATURE_HEADER = "X-Signature"
DEFAULT_SIGNATURE_MODE = "hmac-sha256-hex"

# Optional: protect receiver endpoint (/webhook/*) with Basic Auth:
RECEIVER_BASIC_USER = os.getenv("RECEIVER_BASIC_USER", "").strip()
RECEIVER_BASIC_PASS = os.getenv("RECEIVER_BASIC_PASS", "").strip()

EVENTS = [
    "EVENT_CLIENT_EMAIL_SUBSCRIBED",
    "EVENT_CLIENT_EMAIL_UNSUBSCRIBED",
    "EVENT_CLIENT_NEW",
    "EVENT_CLIENT_CHANGED",
    "EVENT_CLIENT_BONUSES_CHANGED",
    "EVENT_PURCHASE_NEW",
]


# Default phone number used in generated payloads (can be overridden via env)
DEFAULT_PHONE = os.getenv("DEFAULT_PHONE", "+79680125519").strip() or "+79680125519"


def _rnd_phone() -> str:
    # By default we use a fixed, non-personal test number to avoid real data.
    return DEFAULT_PHONE


def _rnd_email() -> str:
    return f"test_{str(uuid.uuid4())[:8]}@example.com"


def _rnd_card() -> str:
    return str(uuid.uuid4().int)[0:13]


def _rnd_txid() -> str:
    return "TX_" + str(uuid.uuid4()).replace("-", "").upper()


def build_test_payload(event_code: str) -> Dict[str, Any]:
    phone = _rnd_phone()
    email = _rnd_email()
    card = _rnd_card()

    if event_code in ("EVENT_CLIENT_EMAIL_SUBSCRIBED", "EVENT_CLIENT_EMAIL_UNSUBSCRIBED"):
        return {
            "client": {"phoneNumber": phone},
            "clientData": {"email": email, "isEmailSubscribed": event_code.endswith("SUBSCRIBED")},
        }

    if event_code == "EVENT_CLIENT_NEW":
        return {
            "clientData": {
                "name": "Тест",
                "surname": "Клиент",
                "patronymicName": "Авто",
                "level": 1,
                "gender": 1,
                "birthdate": "1990-01-01",
                "externalId": str(uuid.uuid4()),
                "phoneNumber": phone,
                "email": email,
                "isChatSubscribed": True,
                "isEmailSubscribed": True,
                "isPhoneSubscribed": True,
            }
        }

    if event_code == "EVENT_CLIENT_CHANGED":
        return {
            "client": {"card": card, "phoneNumber": phone},
            "clientData": {
                "card": card,
                "name": "Тест",
                "surname": "Клиент",
                "patronymicName": "Авто",
                "email": email,
                "level": 1,
                "gender": 1,
                "birthdate": "1990-01-01",
                "isDeleted": False,
                "extraFields": {
                    "city": "Test City",
                    "UtmSource": "test",
                    "UtmCampaign": "test_campaign",
                    "TelegramUserID": str(uuid.uuid4()),
                },
                "phoneNumber": phone,
                "isChatSubscribed": True,
                "isEmailSubscribed": False,
                "isPhoneSubscribed": False,
            }
        }

    if event_code == "EVENT_CLIENT_BONUSES_CHANGED":
        delta = int(str(uuid.uuid4().int)[0:3]) % 500
        return {
            "client": {"externalId": str(uuid.uuid4()), "phoneNumber": phone},
            "bonusesDelta": {"pendingDelta": 0, "availableDelta": -delta},
            "clientBonuses": {"totalAmount": 0, "pendingAmount": 0, "availableAmount": 0},
        }

    if event_code == "EVENT_PURCHASE_NEW":
        executed_at = datetime.now(timezone.utc).astimezone().isoformat()
        price = (int(str(uuid.uuid4().int)[0:3]) % 900) + 100
        collected = int(price * 0.05)
        return {
            "rows": [
                {
                    "qty": 1,
                    "sku": str(int(str(uuid.uuid4().int)[0:4])),
                    "price": float(price),
                    "title": "TEST PRODUCT",
                    "bonuses": {"applied": 0, "collected": collected},
                    "discounts": {"offer": 0.0, "bonuses": 0.0, "initial": 0.0, "rounding": 0.0, "promocode": 0.0},
                    "externalId": str(uuid.uuid4()),
                    "buyingPrice": float(price * 0.6),
                    "totalAmount": float(price),
                    "totalDiscount": 0.0,
                }
            ],
            "shop": {"code": str(uuid.uuid4()), "name": "TEST SHOP"},
            "txid": _rnd_txid(),
            "client": {"phoneNumber": phone},
            "bonuses": {"applied": 0, "collected": collected},
            "cashier": {"code": str(uuid.uuid4()), "name": "TEST CASHIER"},
            "discounts": {"offer": 0.0, "bonuses": 0.0, "initial": 0.0, "rounding": 0.0, "promocode": 0.0},
            "executedAt": executed_at,
            "totalAmount": float(price),
            "totalDiscount": 0.0,
        }

    return {"event": event_code, "note": "No template"}


def sign_payload(raw_body: bytes, secret: str, mode: str) -> str:
    if mode == "hmac-sha256-hex":
        return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    raise ValueError(f"Unsupported signature mode: {mode}")


def split_basic_auth_from_url(url: str) -> Tuple[str, Optional[str], Optional[str]]:
    parts = urlsplit(url)
    user = parts.username
    pwd = parts.password
    if user is None and pwd is None:
        return url, None, None

    host = parts.hostname or ""
    netloc = host
    if parts.port:
        netloc = f"{host}:{parts.port}"
    sanitized = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return sanitized, user, pwd


def basic_auth_header(user: str, pwd: str) -> str:
    token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def require_receiver_basic_auth(request: Request) -> Optional[JSONResponse]:
    if not (RECEIVER_BASIC_USER and RECEIVER_BASIC_PASS):
        return None

    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("basic "):
        return JSONResponse(
            {"ok": False, "error": "Unauthorized"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="webhook-test-lab"'},
        )

    try:
        b64 = auth.split(" ", 1)[1].strip()
        decoded = base64.b64decode(b64).decode("utf-8", errors="strict")
        user, pwd = decoded.split(":", 1)
    except Exception:
        return JSONResponse(
            {"ok": False, "error": "Unauthorized"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="webhook-test-lab"'},
        )

    if user != RECEIVER_BASIC_USER or pwd != RECEIVER_BASIC_PASS:
        return JSONResponse(
            {"ok": False, "error": "Unauthorized"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="webhook-test-lab"'},
        )

    return None


def validate_http_url(url_text: str) -> Optional[str]:
    try:
        p = urlsplit(url_text)
    except Exception as e:
        return f"Некорректный URL: {e}"
    if p.scheme not in ("http", "https"):
        return "Target URL должен начинаться с http:// или https://"
    if not p.netloc:
        return "Target URL должен содержать домен/хост (например https://example.com/path)"
    return None


HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}


def filter_passthrough_headers(src: Dict[str, str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in src.items():
        lk = k.lower()
        if lk in HOP_BY_HOP:
            continue
        if lk == "set-cookie":
            continue
        out[k] = v
    return out


CREATE_SQL = """
CREATE TABLE IF NOT EXISTS inbox (
    id TEXT PRIMARY KEY,
    received_at TEXT NOT NULL,
    path TEXT NOT NULL,
    method TEXT NOT NULL,
    headers_json TEXT NOT NULL,
    body_text TEXT NOT NULL,
    body_json TEXT,
    parse_error TEXT
);
"""


async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(CREATE_SQL)
        await db.commit()


async def add_inbox_item(path: str, method: str, headers: Dict[str, str], body_text: str,
                         body_json: Optional[Dict[str, Any]], parse_error: Optional[str]):
    async with aiosqlite.connect(DB_PATH) as db:
        _id = str(uuid.uuid4())
        received_at = datetime.now(timezone.utc).isoformat()
        await db.execute(
            "INSERT INTO inbox (id, received_at, path, method, headers_json, body_text, body_json, parse_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                _id,
                received_at,
                path,
                method,
                json.dumps(headers, ensure_ascii=False),
                body_text,
                json.dumps(body_json, ensure_ascii=False) if body_json is not None else None,
                parse_error,
            ),
        )
        await db.commit()
        return _id


async def list_inbox(limit: int = 50) -> List[Dict[str, Any]]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT id, received_at, path, method, parse_error FROM inbox ORDER BY received_at DESC LIMIT ?",
            (limit,),
        )
        rows = await cur.fetchall()
        return [dict(r) for r in rows]


async def get_inbox_item(item_id: str) -> Optional[Dict[str, Any]]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT * FROM inbox WHERE id = ?", (item_id,))
        row = await cur.fetchone()
        return dict(row) if row else None


async def clear_inbox():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("DELETE FROM inbox")
        await db.commit()


app = FastAPI(title=APP_TITLE)


@app.on_event("startup")
async def _startup():
    await init_db()


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse(content=INDEX_HTML, status_code=200, headers={"Cache-Control": "no-store"})


@app.get("/api/events")
async def api_events():
    return {"events": EVENTS}


@app.post("/api/generate")
async def api_generate(req: Request):
    data = await req.json()
    event = data.get("event")
    if event not in EVENTS:
        return JSONResponse({"ok": False, "error": "Unknown event"}, status_code=400)
    payload = build_test_payload(event)
    return {"ok": True, "event": event, "payload": payload}


@app.post("/api/send")
async def api_send(req: Request):
    """
    Прозрачный прокси:
    UI -> /api/send (same origin)
    Сервер отправляет вебхук на target и возвращает ответ target (status+body+headers).
    """
    data = await req.json()

    target_url_raw = (data.get("targetUrl") or "").strip()
    event = data.get("event")
    payload = data.get("payload")
    headers = data.get("headers") or {}
    timeout_s = float(data.get("timeoutSec") or 10)

    sig_enabled = bool(data.get("signatureEnabled"))
    sig_secret = (data.get("signatureSecret") or "").strip()
    sig_header = (data.get("signatureHeader") or DEFAULT_SIGNATURE_HEADER).strip()
    sig_mode = (data.get("signatureMode") or DEFAULT_SIGNATURE_MODE).strip()

    basic_enabled = bool(data.get("basicAuthEnabled"))
    basic_user = (data.get("basicAuthUser") or "").strip()
    basic_pass = (data.get("basicAuthPass") or "")

    if not target_url_raw:
        return JSONResponse({"ok": False, "error": "targetUrl is required"}, status_code=400)

    url_err = validate_http_url(target_url_raw)
    if url_err:
        return JSONResponse({"ok": False, "error": url_err}, status_code=400)

    if event not in EVENTS:
        return JSONResponse({"ok": False, "error": "Unknown event"}, status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "error": "payload must be an object"}, status_code=400)

    target_url, url_user, url_pass = split_basic_auth_from_url(target_url_raw)

    auth_user = None
    auth_pass = None
    if basic_enabled:
        if basic_user and basic_pass is not None and basic_pass != "":
            auth_user, auth_pass = basic_user, basic_pass
        elif url_user and url_pass is not None:
            auth_user, auth_pass = url_user, url_pass
        else:
            return JSONResponse(
                {"ok": False, "error": "Basic auth enabled, but username/password not provided (and not found in URL)."},
                status_code=400,
            )
    else:
        if url_user and url_pass is not None:
            auth_user, auth_pass = url_user, url_pass

    body_obj = {"event": event, "data": payload}
    raw_body = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")

    send_headers: Dict[str, str] = {"Content-Type": "application/json"}
    for k, v in headers.items():
        if isinstance(k, str) and k.strip():
            send_headers[k.strip()] = str(v)

    if sig_enabled:
        if not sig_secret:
            return JSONResponse({"ok": False, "error": "signatureSecret is required when signatureEnabled=true"}, status_code=400)
        try:
            signature = sign_payload(raw_body, sig_secret, sig_mode)
        except Exception as e:
            return JSONResponse({"ok": False, "error": f"signature error: {e}"}, status_code=400)
        send_headers[sig_header] = signature

    if auth_user is not None and auth_pass is not None:
        send_headers["Authorization"] = basic_auth_header(auth_user, auth_pass)

    started = time.time()
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=timeout_s) as client:
            resp = await client.post(target_url, content=raw_body, headers=send_headers)

        passthrough_headers = filter_passthrough_headers(dict(resp.headers))

        # Если хочешь вообще без наших следов — удали эти 2 строки:
        elapsed_ms = int((time.time() - started) * 1000)
        passthrough_headers["X-Proxy-ElapsedMs"] = str(elapsed_ms)

        return Response(content=resp.content, status_code=resp.status_code, headers=passthrough_headers)
    except Exception as e:
        elapsed_ms = int((time.time() - started) * 1000)
        return JSONResponse({"ok": False, "error": str(e), "elapsedMs": elapsed_ms}, status_code=502)


@app.get("/api/inbox")
async def api_inbox(limit: int = 50):
    return {"items": await list_inbox(limit=limit)}


@app.get("/api/inbox/{item_id}")
async def api_inbox_item(item_id: str):
    item = await get_inbox_item(item_id)
    if not item:
        return JSONResponse({"error": "Not found"}, status_code=404)

    # В БД храним исходные строки headers_json/body_text/body_json.
    # В ответе отдаём аккуратную структуру без дубликатов.
    headers = json.loads(item["headers_json"])
    body_text = item["body_text"]
    body_parsed = json.loads(item["body_json"]) if item["body_json"] else None

    return {
        "id": item["id"],
        "received_at": item["received_at"],
        "path": item["path"],
        "method": item["method"],
        "parse_error": item["parse_error"],
        "headers": headers,
        "body_text": body_text,
        "body_parsed": body_parsed,
    }


@app.post("/api/inbox/clear")
async def api_inbox_clear():
    await clear_inbox()
    return {"ok": True}


@app.post("/webhook/{token}")
async def webhook_receiver(token: str, request: Request):
    unauthorized = require_receiver_basic_auth(request)
    if unauthorized is not None:
        return unauthorized

    raw = await request.body()
    body_text = raw.decode("utf-8", errors="replace")
    headers = {k: v for k, v in request.headers.items()}

    parsed = None
    parse_error = None
    try:
        parsed = json.loads(body_text)
    except Exception as e:
        parse_error = str(e)

    await add_inbox_item(
        path=str(request.url.path),
        method=request.method,
        headers=headers,
        body_text=body_text,
        body_json=parsed if isinstance(parsed, dict) else ({"_raw": parsed} if parsed is not None else None),
        parse_error=parse_error,
    )

    return {"ok": True, "received": True, "token": token}


INDEX_HTML = r"""
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Webhook Test Lab</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100">
  <div class="max-w-7xl mx-auto p-6 space-y-6">
    <header class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-semibold">Webhook Test Lab</h1>
        <p class="text-slate-400">Отправка тестовых вебхуков + приём на ваш сервер с журналом</p>
      </div>
    </header>

    <div class="flex items-center gap-2">
      <button id="tabSend" class="px-4 py-2 rounded-xl bg-indigo-500/90 hover:bg-indigo-500 font-semibold">Отправка</button>
      <button id="tabRecv" class="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 font-semibold">Приём</button>
    </div>

    <div class="mt-6">
      <section id="senderSection" class="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-4">
        <div class="flex items-center justify-between">
          <h2 class="text-lg font-semibold">Отправка вебхука</h2>
          <button id="btnGenerate" class="px-3 py-2 rounded-xl bg-indigo-500/90 hover:bg-indigo-500 text-sm font-medium">Сгенерировать тело</button>
        </div>

        <div class="space-y-2">
          <label class="text-sm text-slate-300">Target URL</label>
          <input id="targetUrl" class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500"
                 placeholder="https://example.com/webhook" />
          <p class="text-xs text-slate-500">
            URL должен начинаться с <span class="font-mono">http://</span> или <span class="font-mono">https://</span>.
            Basic Auth можно указать в URL: <span class="font-mono">https://login:pass@host/path</span>
          </p>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div class="space-y-2">
            <label class="text-sm text-slate-300">Событие</label>
            <select id="eventSelect" class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500"></select>
          </div>
          <div class="space-y-2">
            <label class="text-sm text-slate-300">Timeout (sec)</label>
            <input id="timeoutSec" type="number" value="10"
                   class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500" />
          </div>
        </div>

        <details class="rounded-xl bg-slate-950/40 border border-slate-800 p-4">
          <summary class="cursor-pointer text-sm text-slate-200 font-medium">Заголовки, подпись, Basic Auth</summary>
          <div class="mt-4 space-y-6">
            <div class="space-y-2">
              <label class="text-sm text-slate-300">Доп. заголовки (JSON объект)</label>
              <textarea id="headersJson" rows="3"
                class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500 font-mono text-sm"
                placeholder='{"X-Test":"1"}'></textarea>
            </div>

            <div class="border-t border-slate-800 pt-4 space-y-4">
              <div class="flex items-center gap-3">
                <input id="signatureEnabled" type="checkbox" class="h-4 w-4" />
                <label for="signatureEnabled" class="text-sm text-slate-200">Добавлять HMAC подпись</label>
              </div>

              <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div class="space-y-2">
                  <label class="text-sm text-slate-300">Signature header</label>
                  <input id="signatureHeader" value="X-Signature"
                    class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500" />
                </div>
                <div class="space-y-2">
                  <label class="text-sm text-slate-300">Mode</label>
                  <select id="signatureMode"
                    class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500">
                    <option value="hmac-sha256-hex">hmac-sha256-hex</option>
                  </select>
                </div>
              </div>

              <div class="space-y-2">
                <label class="text-sm text-slate-300">Secret</label>
                <input id="signatureSecret" type="password"
                  class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500"
                  placeholder="секрет для HMAC (если нужен)" />
              </div>
            </div>

            <div class="border-t border-slate-800 pt-4 space-y-4">
              <div class="flex items-center gap-3">
                <input id="basicAuthEnabled" type="checkbox" class="h-4 w-4" />
                <label for="basicAuthEnabled" class="text-sm text-slate-200">Использовать Basic Auth</label>
              </div>

              <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div class="space-y-2">
                  <label class="text-sm text-slate-300">Login</label>
                  <input id="basicAuthUser"
                    class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500"
                    placeholder="например: maxma" />
                </div>
                <div class="space-y-2">
                  <label class="text-sm text-slate-300">Password</label>
                  <input id="basicAuthPass" type="password"
                    class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500"
                    placeholder="например: GBRtu)3ORf" />
                </div>
              </div>
            </div>
          </div>
        </details>

        <div class="space-y-2">
          <label class="text-sm text-slate-300">Тело data (JSON)</label>
          <textarea id="payloadJson" rows="10"
            class="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none focus:border-indigo-500 font-mono text-sm"></textarea>
        </div>

        <div class="flex items-center gap-3">
          <button id="btnSend" class="px-4 py-2 rounded-xl bg-emerald-500/90 hover:bg-emerald-500 font-semibold">Отправить</button>
          <div id="sendStatus" class="text-sm text-slate-400"></div>
        </div>

        <div class="rounded-xl bg-slate-950/40 border border-slate-800 p-4">
          <div class="text-sm font-semibold mb-2">Ответ целевого сервера</div>
          <p class="text-xs text-slate-500 mb-2">
            Сервис возвращает <b>ответ target URL</b> (status + body) прозрачно.  
            Если target недоступен — будет ошибка прокси (502).
          </p>
          <pre id="sendResult" class="text-xs whitespace-pre-wrap text-slate-200"></pre>
        </div>
      </section>

      <section id="receiverSection" class="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-4 hidden">
        <div class="flex items-center justify-between">
          <h2 class="text-lg font-semibold">Приём вебхуков</h2>
          <div class="flex items-center gap-2">
            <button id="btnRefreshInbox" class="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-sm font-medium">Обновить</button>
            <button id="btnClearInbox" class="px-3 py-2 rounded-xl bg-rose-500/90 hover:bg-rose-500 text-sm font-medium">Очистить</button>
          </div>
        </div>

        <div class="rounded-xl bg-slate-950/40 border border-slate-800 p-4 space-y-2">
          <div class="text-sm text-slate-300">Ваша ссылка для приёма:</div>
          <div class="flex items-center gap-2">
            <input id="receiverUrl" class="flex-1 px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 outline-none"
                   placeholder="Сгенерируйте token ниже" readonly />
            <button id="btnNewToken" class="px-3 py-2 rounded-xl bg-indigo-500/90 hover:bg-indigo-500 text-sm font-medium">Новый token</button>
          </div>
          <p class="text-xs text-slate-500">
            Token — просто удобный “путь” для изоляции тестов (не auth). На HTTP WebCrypto может быть недоступен — есть fallback.
          </p>
        </div>

        <div class="rounded-xl bg-slate-950/40 border border-slate-800 p-4">
          <div class="text-sm font-semibold mb-2">Inbox (последние 50)</div>
          <div id="inboxList" class="space-y-2"></div>
        </div>

        <div class="rounded-xl bg-slate-950/40 border border-slate-800 p-4">
          <div class="text-sm font-semibold mb-2">Детали</div>
          <pre id="inboxDetails" class="text-xs whitespace-pre-wrap text-slate-200"></pre>
        </div>
      </section>
    </div>
  </div>

<script>
  const el = (id) => document.getElementById(id);

  function safeJsonParse(text) {
    try { return { ok:true, value: JSON.parse(text) }; }
    catch(e){ return { ok:false, error: String(e) }; }
  }
  function pretty(obj) { return JSON.stringify(obj, null, 2); }

  function buildReceiverUrl(token) {
    const base = window.location.origin;
    return `${base}/webhook/${token}`;
  }

  function isHttpUrl(urlText) {
    return /^https?:\/\//i.test(urlText);
  }

  function tryAutofillBasicAuthFromUrl(urlText) {
    try {
      const u = new URL(urlText);
      if (u.username || u.password) {
        el('basicAuthEnabled').checked = true;
        el('basicAuthUser').value = decodeURIComponent(u.username || '');
        el('basicAuthPass').value = decodeURIComponent(u.password || '');
      }
    } catch (e) {}
  }

  async function loadEvents() {
    const r = await fetch('/api/events');
    const j = await r.json();
    const sel = el('eventSelect');
    sel.innerHTML = '';
    j.events.forEach(ev => {
      const opt = document.createElement('option');
      opt.value = ev;
      opt.textContent = ev;
      sel.appendChild(opt);
    });
  }

  async function generatePayload() {
    const event = el('eventSelect').value;
    const r = await fetch('/api/generate', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({event})
    });
    const j = await r.json();
    if (!r.ok) {
      el('sendResult').textContent = pretty(j);
      return;
    }
    el('payloadJson').value = pretty(j.payload);
  }

  async function sendWebhook() {
    el('sendStatus').textContent = '';
    el('sendResult').textContent = '';

    const targetUrl = el('targetUrl').value.trim();
    if (!isHttpUrl(targetUrl)) {
      el('sendStatus').textContent = 'Ошибка: неверный URL';
      el('sendResult').textContent = "Target URL должен начинаться с http:// или https://\n(запрос не отправлялся)";
      el('targetUrl').focus();
      return;
    }

    el('sendStatus').textContent = 'Отправка...';

    const event = el('eventSelect').value;
    const timeoutSec = Number(el('timeoutSec').value || 10);

    const payloadParsed = safeJsonParse(el('payloadJson').value);
    if (!payloadParsed.ok) {
      el('sendStatus').textContent = 'Ошибка JSON тела';
      el('sendResult').textContent = payloadParsed.error;
      return;
    }

    let headers = {};
    const headersText = el('headersJson').value.trim();
    if (headersText) {
      const headersParsed = safeJsonParse(headersText);
      if (!headersParsed.ok || typeof headersParsed.value !== 'object' || Array.isArray(headersParsed.value)) {
        el('sendStatus').textContent = 'Ошибка JSON заголовков';
        el('sendResult').textContent = headersParsed.ok ? 'headers must be object' : headersParsed.error;
        return;
      }
      headers = headersParsed.value;
    }

    const body = {
      targetUrl,
      event,
      payload: payloadParsed.value,
      headers,
      timeoutSec,
      signatureEnabled: el('signatureEnabled').checked,
      signatureHeader: el('signatureHeader').value.trim(),
      signatureMode: el('signatureMode').value,
      signatureSecret: el('signatureSecret').value,
      basicAuthEnabled: el('basicAuthEnabled').checked,
      basicAuthUser: el('basicAuthUser').value,
      basicAuthPass: el('basicAuthPass').value
    };

    const r = await fetch('/api/send', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify(body)
    });

    const statusLine = `HTTP ${r.status} ${r.statusText || ''}`.trim();

    const rawText = await r.text();
    let bodyText = rawText;

    const parsed = safeJsonParse(rawText);
    if (parsed.ok) bodyText = pretty(parsed.value);

    const elapsed = r.headers.get('x-proxy-elapsedms');
    const meta = elapsed ? `\nX-Proxy-ElapsedMs: ${elapsed}ms` : '';
    el('sendStatus').textContent = r.ok ? `OK (${r.status})` : `Ошибка (${r.status})`;
    el('sendResult').textContent = `${statusLine}${meta}\n\n${bodyText}`;
  }

  async function refreshInbox() {
    const r = await fetch('/api/inbox?limit=50');
    const j = await r.json();
    const list = el('inboxList');
    list.innerHTML = '';

    j.items.forEach(item => {
      const btn = document.createElement('button');
      btn.className = "w-full text-left px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 hover:border-indigo-500";
      const dt = new Date(item.received_at);
      btn.innerHTML = `
        <div class="flex items-center justify-between">
          <div class="text-sm font-medium">${item.method} <span class="text-slate-400">${item.path}</span></div>
          <div class="text-xs text-slate-400">${dt.toLocaleString()}</div>
        </div>
        <div class="text-xs ${item.parse_error ? 'text-rose-300' : 'text-emerald-300'}">
          ${item.parse_error ? 'JSON parse error' : 'JSON OK'}
        </div>
      `;
      btn.onclick = async () => {
        const rr = await fetch(`/api/inbox/${item.id}`);
        const jj = await rr.json();
        el('inboxDetails').textContent = pretty(jj);
      };
      list.appendChild(btn);
    });

    if (!j.items.length) {
      list.innerHTML = '<div class="text-sm text-slate-400">Пока пусто. Отправьте что-то на /webhook/&lt;token&gt;</div>';
    }
  }

  async function clearInbox() {
    await fetch('/api/inbox/clear', {method:'POST'});
    el('inboxDetails').textContent = '';
    await refreshInbox();
  }

  function newToken() {
    let token = "";
    try {
      if (window.crypto && crypto.randomUUID) token = crypto.randomUUID().slice(0, 8);
    } catch (e) {}
    if (!token) {
      token = (Math.random().toString(16).slice(2) + Math.random().toString(16).slice(2)).slice(0, 8);
    }
    el('receiverUrl').value = buildReceiverUrl(token);
  }


  function setTab(which) {
    const send = el('senderSection');
    const recv = el('receiverSection');
    const bSend = el('tabSend');
    const bRecv = el('tabRecv');

    if (which === 'recv') {
      send.classList.add('hidden');
      recv.classList.remove('hidden');
      bSend.className = "px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 font-semibold";
      bRecv.className = "px-4 py-2 rounded-xl bg-indigo-500/90 hover:bg-indigo-500 font-semibold";
    } else {
      recv.classList.add('hidden');
      send.classList.remove('hidden');
      bRecv.className = "px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 font-semibold";
      bSend.className = "px-4 py-2 rounded-xl bg-indigo-500/90 hover:bg-indigo-500 font-semibold";
    }
  }

  async function init() {
    setTab('send');
    await loadEvents();
    newToken();
    await generatePayload();
    await refreshInbox();
    setInterval(refreshInbox, 2000);
  }

  el('btnGenerate').onclick = generatePayload;
  el('btnSend').onclick = sendWebhook;
  el('btnRefreshInbox').onclick = refreshInbox;
  el('btnClearInbox').onclick = clearInbox;
  el('btnNewToken').onclick = newToken;

  el('tabSend').onclick = () => setTab('send');
  el('tabRecv').onclick = () => setTab('recv');

  el('targetUrl').addEventListener('blur', (e) => tryAutofillBasicAuthFromUrl(e.target.value));

  init();
</script>
</body>
</html>
"""

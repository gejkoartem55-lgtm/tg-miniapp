import os
import json
import hmac
import hashlib
import time
from urllib.parse import parse_qsl

from aiohttp import web, ClientSession

# ── Настройки (через переменные окружения) ──────────────────────────────
BOT_TOKEN = os.environ.get("BOT_TOKEN", "")      # токен бота от @BotFather
ADMIN_ID = os.environ.get("ADMIN_ID", "")        # твой Telegram ID (куда слать уведомления)
PORT = int(os.environ.get("PORT", "8080"))
MAX_AGE = 24 * 60 * 60                            # не принимать данные старше суток (защита от повтора)

HERE = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(HERE, "opens.jsonl")     # сюда пишется каждый заход


def verify_init_data(init_data: str):
    """Проверяет подпись Telegram. Возвращает (user, source) если всё честно, иначе None."""
    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = pairs.pop("hash", None)
    if not received_hash:
        return None

    # проверка свежести
    auth_date = pairs.get("auth_date", "")
    if auth_date.isdigit() and time.time() - int(auth_date) > MAX_AGE:
        return None

    data_check_string = "\n".join(f"{k}={pairs[k]}" for k in sorted(pairs))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    computed = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(computed, received_hash):
        return None

    user_raw = pairs.get("user")
    if not user_raw:
        return None
    return json.loads(user_raw), pairs.get("start_param", "")


async def notify_admin(text: str):
    if not ADMIN_ID:
        return
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    async with ClientSession() as session:
        await session.post(url, json={
            "chat_id": ADMIN_ID,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        })


def log_open(user: dict, source: str) -> dict:
    record = {
        "ts": int(time.time()),
        "id": user.get("id"),
        "username": user.get("username"),
        "first_name": user.get("first_name"),
        "last_name": user.get("last_name"),
        "lang": user.get("language_code"),
        "premium": user.get("is_premium", False),
        "source": source,
    }
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def format_message(user: dict, source: str) -> str:
    uid = user.get("id")
    uname = user.get("username")
    name = " ".join(p for p in [user.get("first_name"), user.get("last_name")] if p)
    link = f'<a href="tg://user?id={uid}">{name or uid}</a>'
    lines = ["\U0001F440 <b>Новый заход в приложение</b>", f"Кто: {link}"]
    if uname:
        lines.append(f"Username: @{uname}")
    lines.append(f"ID: <code>{uid}</code>")
    if source:
        lines.append(f"Источник: {source}")
    if user.get("is_premium"):
        lines.append("\u2B50 Premium")
    return "\n".join(lines)


async def handle_open(request: web.Request):
    raw = await request.text()
    result = verify_init_data(raw)
    if not result:
        return web.json_response({"ok": False, "error": "bad signature"}, status=403)
    user, source = result
    log_open(user, source)
    await notify_admin(format_message(user, source))
    return web.json_response({"ok": True, "name": user.get("first_name", "")})


async def handle_index(request: web.Request):
    return web.FileResponse(os.path.join(HERE, "index.html"))


def build_app():
    app = web.Application()
    app.router.add_get("/", handle_index)
    app.router.add_post("/open", handle_open)
    return app


if __name__ == "__main__":
    if not BOT_TOKEN:
        raise SystemExit("Задай переменную окружения BOT_TOKEN")
    web.run_app(build_app(), port=PORT)

"""Standalone service installed on the foreign server by Mobocloud."""
import argparse
import base64
import hashlib
import stat
import tempfile
from contextlib import contextmanager
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler


MAX_REQUEST = 131072
SCHEMA = """
create table if not exists state(key text primary key, value text not null);
create table if not exists commands(id integer primary key, feed integer not null, answered integer not null default 0,
  operation text not null default 'speed', hours integer, data text);
create table if not exists outgoing(id text primary key, text text not null, markup text,
  attempts integer not null default 0, due real not null default 0, sent integer not null default 0);
"""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class TelegramPollingConflict(ValueError):
    pass


def json_request(url, data, timeout=8):
    request = Request(url, json.dumps(data).encode(), {"Content-Type": "application/json"})
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        body = response.read(MAX_REQUEST + 1)
    if len(body) > MAX_REQUEST:
        raise ValueError("response_too_large")
    return json.loads(body)


def telegram(token, method, data, timeout=8):
    try:
        response = json_request(f"https://api.telegram.org/bot{token}/{method}", data, timeout)
    except HTTPError as exc:
        if method == "getUpdates" and exc.code == 409:
            raise TelegramPollingConflict("telegram_poll_conflict") from None
        raise
    if not response.get("ok"):
        description = str(response.get("description", ""))
        if method == "getUpdates" and (response.get("error_code") == 409
                or re.search(r"conflict|other getUpdates|terminated by", description, re.I)):
            raise TelegramPollingConflict("telegram_poll_conflict")
        raise ValueError("telegram_api_error")
    return response["result"]


@contextmanager
def database(path):
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("pragma secure_delete=on")
    try:
        with db:
            yield db
    finally:
        db.close()


def set_state(db, key, value):
    db.execute("insert into state values(?,?) on conflict(key) do update set value=excluded.value",
               (key, json.dumps(redact_urls(value))))


def get_state(db, key, default):
    row = db.execute("select value from state where key=?", (key,)).fetchone()
    return json.loads(row["value"]) if row else default


def record_poll_conflict(db, now=None):
    now = int(time.time() if now is None else now)
    count = int(get_state(db, "poll_conflict_count", 0)) + 1
    set_state(db, "poll_conflict_at", now)
    set_state(db, "poll_conflict_count", count)
    return count


DATA_PREFIX = "fernet:v1:"


def command_cipher(db, secret=None):
    # Lazy import keeps the stdlib-only SSH client/bootstrap usable.
    from cryptography.fernet import Fernet
    if secret is not None:
        material = secret.encode() if isinstance(secret, str) else secret
        return Fernet(base64.urlsafe_b64encode(hashlib.sha256(
            b"mobocloud-relay-command-v1\0" + material).digest()))
    filename = db.execute("pragma database_list").fetchone()[2]
    if not filename:
        raise ValueError("relay_command_key_requires_file")
    keyfile = Path(filename + ".key")
    if not keyfile.exists():
        # Publish a complete key atomically; concurrent connections reuse the winner.
        with tempfile.NamedTemporaryFile(dir=keyfile.parent, delete=False) as staged:
            temporary = Path(staged.name)
            try:
                os.fchmod(staged.fileno(), 0o600)
                staged.write(Fernet.generate_key())
                staged.flush()
                os.fsync(staged.fileno())
                try:
                    os.link(temporary, keyfile)
                except FileExistsError:
                    pass
            finally:
                temporary.unlink(missing_ok=True)
    fd = os.open(keyfile, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
            raise ValueError("relay_command_key_permissions")
        return Fernet(handle.read())


def encrypt_command(db, data, secret=None):
    return DATA_PREFIX + command_cipher(db, secret).encrypt(json.dumps(data).encode()).decode()


def decrypt_command(db, data, secret=None):
    from cryptography.fernet import InvalidToken
    try:
        if not isinstance(data, str) or not data.startswith(DATA_PREFIX):
            raise ValueError
        value = json.loads(command_cipher(db, secret).decrypt(data[len(DATA_PREFIX):].encode()))
        if not isinstance(value, dict):
            raise ValueError
        return value
    except (InvalidToken, ValueError, TypeError, UnicodeError):
        raise ValueError("relay_command_unreadable") from None


def initialize(db, secret=None):
    db.executescript(SCHEMA)
    columns = {row[1] for row in db.execute("pragma table_info(commands)")}
    if "operation" not in columns:
        db.execute("alter table commands add column operation text not null default 'speed'")
    if "hours" not in columns:
        db.execute("alter table commands add column hours integer")
    if "data" not in columns:
        db.execute("alter table commands add column data text")
    db.execute("pragma secure_delete=on")
    for row in db.execute("select id,answered,data from commands where data is not null").fetchall():
        if row["answered"]:
            db.execute("update commands set data=null where id=?", (row["id"],))
        elif not str(row["data"]).startswith(DATA_PREFIX):
            try:
                value = json.loads(row["data"])
                if not isinstance(value, dict):
                    raise ValueError
                encrypted = encrypt_command(db, value, secret)
                db.execute("update commands set data=? where id=?", (encrypted, row["id"]))
            except (ValueError, TypeError):
                db.execute("update commands set answered=1,data=null where id=?", (row["id"],))
    for table, columns in (("state", ("value",)), ("outgoing", ("text", "markup"))):
        for row in db.execute(f"select rowid,* from {table}").fetchall():
            for column in columns:
                value = row[column]
                if value is not None:
                    # Parse JSON first so escaped URLs are redacted, too.
                    if table == "state" or column == "markup":
                        clean = json.dumps(redact_urls(json.loads(value)))
                    else:
                        clean = redact_urls(value)
                    if clean != value:
                        db.execute(f"update {table} set {column}=? where rowid=?", (clean, row["rowid"]))
    # Startup only, before worker threads. Repeat after interrupted migrations
    # to erase historical freelist bytes, even when all live rows are encrypted.
    # Fail closed on busy checkpoints rather than retain plaintext in the WAL.
    set_state(db, "command_storage_version", 1)
    db.commit()
    if db.execute("pragma wal_checkpoint(truncate)").fetchone()[0]:
        raise ValueError("relay_storage_checkpoint_busy")
    db.execute("vacuum")
    if db.execute("pragma wal_checkpoint(truncate)").fetchone()[0]:
        raise ValueError("relay_storage_checkpoint_busy")


def redact_urls(value):
    if isinstance(value, str):
        return re.sub(r"(?:[a-zA-Z][a-zA-Z0-9+.-]*://|www\.)[^\s<>\"']+", "[نشانی پنهان]", value)
    if isinstance(value, dict):
        return {key: redact_urls(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_urls(item) for item in value]
    return value


def enqueue_message(db, key, text, markup=None):
    db.execute("insert or ignore into outgoing(id,text,markup) values(?,?,?)",
               (key, redact_urls(text)[:3500], json.dumps(redact_urls(markup)) if markup else None))


def synchronize(db, payload, secret=None):
    db.execute("begin immediate")
    set_state(db, "feeds", payload["feeds"])
    set_state(db, "agent_seen", int(time.time()))
    scheduling = payload.get("schedule_version") == 1
    set_state(db, "scheduling", scheduling)
    management = payload.get("management_version") == 1
    set_state(db, "management", management)
    accepted = []
    for report in payload["reports"]:
        key = report["id"]
        enqueue_message(db, f"round:{key}", report["text"])
        accepted.append(key)
    acknowledged = []
    for ack in payload["acks"]:
        command = ack["id"]
        if db.execute("update commands set answered=1,data=null where id=? and answered=0", (command,)).rowcount:
            enqueue_message(db, f"ack:{command}", ack["text"])
        acknowledged.append(command)
    pending = db.execute("""select id,feed,operation,hours,data from commands
        where answered=0 and (operation='speed'
          or (? and operation in ('ping','ping_schedule','speed_schedule'))
          or (? and operation in ('feed_add','feed_rename','feed_url','feed_enable','feed_delete')))
        order by id limit 25""", (scheduling, management))
    commands = []
    for row in pending:
        command = dict(row)
        data = command.pop("data")
        if command["operation"].startswith("feed_"):
            try:
                command["data"] = decrypt_command(db, data, secret) if data else {}
            except (ValueError, OSError):
                # A lost/rotated key or corrupt row must not block other commands.
                db.execute("update commands set answered=1,data=null where id=?", (command["id"],))
                enqueue_message(db, f"unreadable:{command['id']}",
                                "درخواست قابل بازیابی نیست؛ دوباره از مدیریت اشتراک‌ها تلاش کن.")
                continue
        commands.append(command)
    return {"accepted": accepted, "acknowledged": acknowledged, "commands": commands}


def schedule_label(hours):
    return f"هر {hours} ساعت" if hours else "خاموش"


def button(text, action):
    return {"text": text, "callback_data": action}


def subscriptions_menu(feeds, action, page=0):
    page = min(page, max(0, (len(feeds) - 1) // PAGE_SIZE))
    buttons = [[button(f"#{feed['id']} {safe_name(feed)}", f"{action}:{feed['id']}")]
               for feed in feeds[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]]
    navigation = []
    if page:
        navigation.append(button("قبلی", f"page:{action}:{page - 1}"))
    if (page + 1) * PAGE_SIZE < len(feeds):
        navigation.append(button("بعدی", f"page:{action}:{page + 1}"))
    if navigation:
        buttons.append(navigation)
    return buttons


def main_menu():
    return [[button("📋 مدیریت اشتراک‌ها", "manage")],
            [button("⚡ تست سرعت", "test"), button("📶 پینگ", "ping")],
            [button("⏱ زمان‌بندی", "schedule"), button("❓ راهنما", "menu")]]


def feed_active(feed):
    return feed.get("speed_hours", 0) > 0 or feed.get("ping_hours", 0) > 0


def safe_name(feed):
    name = str(feed.get("name", ""))
    if feed.get("url"):
        name = name.replace(str(feed["url"]), "[نشانی پنهان]")
    return redact_urls(name)[:60]


PAGE_SIZE = 10
WIZARD_TTL = 300


def clear_pending(db):
    db.execute("delete from state where key='management_pending'")


def management_update(db, text, feeds, fresh, send, chat, update_id, callback, secret=None):
    if text == "/subscriptions" and get_state(db, "management", False):
        text = "manage"
    pending = get_state(db, "management_pending", None)
    if text in ("/cancel", "manage:cancel"):
        clear_pending(db)
        send("عملیات لغو شد.", main_menu())
        return True
    if pending and (pending.get("chat") != chat or pending.get("expires", 0) <= time.time()):
        clear_pending(db)
        pending = None
        if not callback and not text.startswith("/"):
            send("مهلت عملیات تمام شده است؛ از مدیریت اشتراک‌ها دوباره شروع کن.", main_menu())
            return True
    if pending and (callback or text.startswith("/")) and not text.startswith("manage:confirm:"):
        clear_pending(db)
        pending = None
    management_action = text in ("manage", "/manage") or text.startswith("manage:")
    wizard_input = pending and not callback and not text.startswith("/")
    if not management_action and not wizard_input:
        return False
    if not fresh:
        clear_pending(db)
        send("ارتباط با پنل به‌روز نیست؛ کمی صبر کن و دوباره تلاش کن.")
    elif not get_state(db, "management", False):
        clear_pending(db)
        send("مدیریت اشتراک‌ها در این نسخه فعال نیست؛ پنل را به‌روز و دوباره متصل کن.")
    elif text.startswith("manage:confirm:"):
        match = re.fullmatch(r"manage:confirm:([0-9]{1,12}):([A-Za-z0-9_-]{16})", text)
        clear_pending(db)
        if (not match or not pending or pending.get("step") != "delete"
                or pending.get("feed") != int(match[1]) or pending.get("chat") != chat
                or pending.get("expires", 0) <= time.time()
                or not hmac.compare_digest(pending.get("token", ""), match[2])
                or not any(f["id"] == int(match[1]) for f in feeds)):
            send("تأیید حذف معتبر نیست یا منقضی شده؛ دوباره از صفحه اشتراک شروع کن.")
        else:
            db.execute("insert or ignore into commands(id,feed,operation) values(?,?,'feed_delete')",
                       (update_id, int(match[1])))
            send("درخواست حذف ثبت شد؛ نتیجه پس از پردازش پنل می‌رسد.", [[button("اشتراک‌ها", "manage")]])
    elif wizard_input:
        feed = next((f for f in feeds if f["id"] == pending.get("feed")), None)
        if pending.get("feed") and not feed:
            clear_pending(db)
            send("اشتراک در دسترس نیست؛ فهرست را دوباره باز کن.")
        elif pending["step"] in ("add_name", "rename"):
            name = text.strip()
            if not 1 <= len(name) <= 80 or redact_urls(name) != name or any(ord(c) < 32 for c in name):
                send("نام معتبر و کوتاه، بدون نشانی بفرست.")
            elif pending["step"] == "rename":
                db.execute("insert or ignore into commands(id,feed,operation,data) values(?,?,'feed_rename',?)",
                           (update_id, pending["feed"], encrypt_command(db, {"name": name}, secret)))
                clear_pending(db)
                send("درخواست تغییر نام ثبت شد؛ نتیجه پس از پردازش پنل می‌رسد.")
            else:
                pending.update(step="add_url", name=name)
                set_state(db, "management_pending", pending)
                send("نشانی اشتراک را بفرست. نشانی در پاسخ‌ها نمایش داده نمی‌شود.")
        elif pending["step"] in ("add_url", "url"):
            url = text.strip()
            try:
                parsed = urlsplit(url)
                valid = parsed.scheme == "https" and parsed.hostname and len(url) <= 4096 and not any(c.isspace() for c in url)
            except ValueError:
                valid = False
            if not valid:
                send("نشانی معتبر با https بفرست؛ یا /cancel را بزن.")
            else:
                data = {"url": url}
                if pending["step"] == "add_url":
                    data["name"] = pending["name"]
                db.execute("insert or ignore into commands(id,feed,operation,data) values(?,?,?,?)",
                           (update_id, pending.get("feed", 0), "feed_add" if pending["step"] == "add_url" else "feed_url", encrypt_command(db, data, secret)))
                clear_pending(db)
                send("درخواست ثبت شد؛ نتیجه پس از پردازش پنل می‌رسد.", [[button("اشتراک‌ها", "manage")]])
    elif text == "manage:add":
        set_state(db, "management_pending", {"step": "add_name", "chat": chat, "expires": time.time() + WIZARD_TTL})
        send("نام اشتراک جدید را بفرست. برای لغو /cancel را بزن.", [[button("لغو", "manage:cancel")]])
    elif text in ("manage", "/manage") or re.fullmatch(r"manage:page:[0-9]{1,6}", text):
        page = int(text.rsplit(":", 1)[-1]) if text.startswith("manage:page:") else 0
        page = min(page, max(0, (len(feeds) - 1) // PAGE_SIZE))
        buttons = [[button(f"{'🟢' if feed_active(feed) else '⚪'} #{feed['id']} {safe_name(feed)}",
                           f"manage:feed:{feed['id']}")] for feed in feeds[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]]
        navigation = []
        if page:
            navigation.append(button("قبلی", f"manage:page:{page - 1}"))
        if (page + 1) * PAGE_SIZE < len(feeds):
            navigation.append(button("بعدی", f"manage:page:{page + 1}"))
        if navigation:
            buttons.append(navigation)
        buttons.extend([[button("➕ افزودن اشتراک", "manage:add")], [button("منوی اصلی", "menu")]])
        send(f"اشتراک‌ها — صفحه {page + 1}\nبرای مشاهده و مدیریت، اشتراک را انتخاب کن." if feeds
             else "هنوز اشتراکی همگام نشده است.", buttons)
    else:
        match = re.fullmatch(r"manage:(feed|rename|url|enable|delete):([0-9]{1,12})(?::([01]))?", text)
        feed = next((f for f in feeds if match and f["id"] == int(match[2])), None)
        if not feed:
            send("اشتراک در دسترس نیست؛ فهرست را دوباره باز کن.", [[button("اشتراک‌ها", "manage")]])
        elif match[1] == "delete":
            token = secrets.token_urlsafe(12)
            set_state(db, "management_pending", {"step": "delete", "feed": feed["id"], "chat": chat,
                                                 "token": token, "expires": time.time() + WIZARD_TTL})
            send(f"حذف اشتراک #{feed['id']} — {safe_name(feed)} را تأیید می‌کنی؟ این کار برگشت‌پذیر نیست.",
                 [[button("بله، حذف شود", f"manage:confirm:{feed['id']}:{token}"), button("لغو", "manage:cancel")]])
        elif match[1] in ("rename", "url"):
            set_state(db, "management_pending", {"step": match[1], "feed": feed["id"], "chat": chat,
                                                 "expires": time.time() + WIZARD_TTL})
            send("نام جدید اشتراک را بفرست." if match[1] == "rename" else "نشانی جدید اشتراک را بفرست؛ نشانی نمایش داده نمی‌شود.",
                 [[button("لغو", "manage:cancel")]])
        elif match[1] == "enable" and match[3] is not None:
            db.execute("insert or ignore into commands(id,feed,operation,data) values(?,?,'feed_enable',?)",
                       (update_id, feed["id"], encrypt_command(db, {"enabled": match[3] == "1"}, secret)))
            clear_pending(db)
            send("درخواست تغییر وضعیت ثبت شد؛ نتیجه پس از پردازش پنل می‌رسد.")
        else:
            fid = feed["id"]
            enabled = feed_active(feed)
            send(f"اشتراک #{fid} — {safe_name(feed)}\nوضعیت: {'فعال' if enabled else 'غیرفعال'}\n"
                 f"تعداد کانفیگ: {feed.get('config_count', '—')}\n"
                 f"زمان‌بندی پینگ: {feed.get('ping_hours', 0)} ساعت\n"
                 f"زمان‌بندی سرعت: {feed.get('speed_hours', 0)} ساعت",
                 [[button("⚡ تست سرعت", f"test:{fid}"), button("📶 پینگ", f"ping:{fid}")],
                  [button("⏱ زمان‌بندی", f"schedule:{fid}")],
                  [button("تغییر نام", f"manage:rename:{fid}"), button("تغییر نشانی", f"manage:url:{fid}")],
                  [button("توقف همهٔ زمان‌بندی‌ها" if enabled else "فعال کردن زمان‌بندی سرعت", f"manage:enable:{fid}:{0 if enabled else 1}")],
                  [button("🗑 حذف", f"manage:delete:{fid}"), button("اشتراک‌ها", "manage")]])
    return True


def scheduling_menu(feed):
    fid = feed["id"]
    return [[button(f"پینگ · {schedule_label(feed.get('ping_hours', 0))}", f"period:ping:{fid}")],
            [button(f"سرعت · {schedule_label(feed.get('speed_hours', 0))}", f"period:speed:{fid}")],
            [button("بازگشت به اشتراک‌ها", "schedule")]]


def period_menu(mode, fid):
    options = [button(f"{hours} ساعت", f"set:{mode}:{fid}:{hours}") for hours in (1, 2, 3, 4, 6, 12, 24)]
    return [options[:3], options[3:], [button("خاموش", f"set:{mode}:{fid}:0"), button("بازگشت", f"schedule:{fid}")]]


def period_command(text):
    callback = re.fullmatch(r"set:(ping|speed):([0-9]{1,12}):([0-9]{1,3})", text)
    typed = re.fullmatch(r"/(ping|speed)_every ([0-9]{1,12}) ([0-9]{1,3})", text)
    match = callback or typed
    return match.groups() if match else None


def apply_update(db, update, chat, secret=None):
    """Commit the authorized command and offset together before acknowledging it."""
    update_id = update["update_id"]
    callback = update.get("callback_query")
    message = callback.get("message", {}) if callback else update.get("message", {})
    sender = callback.get("from", {}) if callback else message.get("from", {})
    source = message.get("chat", {})
    permitted = (source.get("type") == "private" and source.get("id") == chat
                 and sender.get("id") == chat)
    db.execute("begin immediate")
    if update_id < get_state(db, "offset", 0):
        return None
    set_state(db, "offset", update_id + 1)
    if not permitted:
        return None
    text = callback.get("data", "") if callback else message.get("text", "")
    feeds = get_state(db, "feeds", [])
    scheduling = get_state(db, "scheduling", False)
    fresh = time.time() - get_state(db, "agent_seen", 0) < 90

    def send(message, buttons=None):
        enqueue_message(db, f"update:{update_id}", message, {"inline_keyboard": buttons} if buttons else None)

    if management_update(db, text, feeds, fresh, send, chat, update_id, callback, secret):
        pass
    elif text in ("/start", "/help"):
        note = "" if scheduling else "\n\nپینگ و زمان‌بندی فعال نیست؛ آن‌ها را از پنل فعال کن."
        send("به موبوکلاد خوش آمدی. یک گزینه را انتخاب کن." + note, main_menu())
    elif text == "menu":
        send("منوی اصلی", main_menu())
    elif text in ("/subscriptions", "/test", "test", "/ping", "ping", "/schedule", "schedule") or re.fullmatch(r"page:(test|ping|schedule):[0-9]{1,6}", text):
        action = text.strip("/")
        page = 0
        if text.startswith("page:"):
            _, action, page_text = text.split(":")
            page = int(page_text)
        action = action if action in ("ping", "schedule") else "test"
        if not fresh:
            send("ارتباط با پنل به‌روز نیست؛ کمی صبر کن و دوباره /test را بزن.")
        elif action != "test" and not scheduling:
            send("برای استفاده از پینگ و زمان‌بندی، پنل را به‌روز و دوباره متصل کن.")
        else:
            buttons = subscriptions_menu(feeds, action, page)
            send("یک اشتراک را انتخاب کن." if buttons else "هنوز اشتراکی همگام نشده است.", buttons)
    elif text == "/status":
        conflict_at = get_state(db, "poll_conflict_at", 0)
        if get_state(db, "management", False):
            active_count = sum(feed_active(feed) for feed in feeds)
            status = "پنل متصل است." if fresh else "ارتباط با پنل به‌روز نیست؛ وضعیت زیر مربوط به آخرین همگام‌سازی است."
            if conflict_at and time.time() - conflict_at < 600:
                status += "\n⚠️ چند نمونهٔ ربات یا وب‌هوک فعال است؛ اتصال ربات را بررسی کن."
            send(f"{status}\nاشتراک‌ها: {len(feeds)}\nفعال: {active_count}\nغیرفعال: {len(feeds) - active_count}", main_menu())
        elif conflict_at and time.time() - conflict_at < 600:
            send("⚠️ Telegram sees more than one bot instance or an active webhook; check for another relay using this bot.")
        else:
            active = time.time() - get_state(db, "agent_seen", 0) < 90
            send("Mobocloud in Iran is connected." if active
                 else "The last connection from Mobocloud in Iran is older than 90 seconds.")
    else:
        menu = re.fullmatch(r"(?:schedule:|period:(ping|speed):)([0-9]{1,12})", text)
        run = re.fullmatch(r"/?(test|ping)(?::| )([0-9]{1,12})", text)
        set_period = period_command(text)
        if menu or run or set_period:
            mode, id_text = set_period[:2] if set_period else (menu or run).groups()
            feed = next((feed for feed in feeds if feed["id"] == int(id_text)), None)
            if not fresh:
                send("ارتباط با پنل به‌روز نیست؛ کمی صبر کن و دوباره /test را بزن.")
            elif not scheduling and (not run or mode != "test"):
                send("برای استفاده از پینگ و زمان‌بندی، پنل را به‌روز و دوباره متصل کن.")
            elif not feed:
                send("Subscription unavailable. Open /test or /schedule to refresh the list.")
            elif menu:
                if mode:
                    send(f"فاصلهٔ زمانی {'پینگ' if mode == 'ping' else 'سرعت'} را انتخاب کن.\nبرای بازهٔ دلخواه، /{mode}_every {feed['id']} HOURS را با عدد صحیح ۱ تا ۱۶۸ بفرست؛ صفر یعنی خاموش.",
                         period_menu(mode, feed["id"]))
                else:
                    send(f"زمان‌بندی اشتراک #{feed['id']} {safe_name(feed)}", scheduling_menu(feed))
            else:
                hours = int(set_period[2]) if set_period else None
                if hours is not None and hours > 168:
                    send("بازهٔ ۱ تا ۱۶۸ ساعت را انتخاب کن؛ صفر یعنی خاموش.")
                else:
                    operation = f"{mode}_schedule" if set_period else ("speed" if mode == "test" else "ping")
                    db.execute("insert or ignore into commands(id,feed,operation,hours) values(?,?,?,?)",
                               (update_id,feed["id"],operation,hours))
    return callback["id"] if callback else None


def bot_loop(path, config):
    while True:
        try:
            with database(path) as db:
                pending = db.execute("select * from outgoing where sent=0 and due<=? order by rowid limit 1",
                                     (time.time(),)).fetchone()
                offset = get_state(db, "offset", 0)
            if pending:
                try:
                    data = {"chat_id": config["chat"], "text": pending["text"]}
                    if pending["markup"]:
                        data["reply_markup"] = json.loads(pending["markup"])
                    telegram(config["token"], "sendMessage", data)
                except (OSError, URLError, ValueError):
                    with database(path) as db:
                        db.execute("update outgoing set attempts=attempts+1,due=? where id=?",
                                   (time.time()+min(3600, 20 * 2**min(8, pending["attempts"])),pending["id"]))
                else:
                    with database(path) as db:
                        db.execute("update outgoing set sent=1 where id=?", (pending["id"],))
            updates = telegram(config["token"], "getUpdates",
                               {"offset": offset, "timeout": 5, "limit": 25,
                                "allowed_updates": ["message", "callback_query"]}, timeout=12)
            for update in updates:
                with database(path) as db:
                    callback = apply_update(db, update, config["chat"], config["secret"])
                if callback:
                    telegram(config["token"], "answerCallbackQuery", {"callback_query_id": callback})
        except TelegramPollingConflict:
            with database(path) as db:
                record_poll_conflict(db)
            time.sleep(5)
        except (OSError, URLError, ValueError, TypeError, KeyError, sqlite3.Error):
            time.sleep(5)


def serve(config):
    path = Path(os.environ["STATE_DIRECTORY"]) / (config["link_id"] + ".sqlite")
    with database(path) as db:
        initialize(db, config["secret"])

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, data):
            body = json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                self.reply(200, {"ok": True, "link_id": config["link_id"]})
            else:
                self.reply(404, {})

        def do_POST(self):
            if self.path != "/sync":
                self.reply(404, {})
                return
            self.connection.settimeout(5)
            try:
                length = int(self.headers.get("Content-Length", "-1"))
                if not 0 < length <= MAX_REQUEST:
                    raise ValueError
                payload = json.loads(self.rfile.read(length))
                if not hmac.compare_digest(payload.pop("secret"), config["secret"]):
                    self.reply(403, {})
                    return
                with database(path) as db:
                    result = synchronize(db, payload, config["secret"])
            except (OSError, ValueError, TypeError, KeyError, sqlite3.Error):
                self.reply(400, {})
                return
            self.reply(200, result)

    with HTTPServer(("127.0.0.1", config["port"]), Handler) as server:
        threading.Thread(target=bot_loop, args=(path, config), daemon=True).start()
        server.serve_forever()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["serve", "client"])
    parser.add_argument("port", type=int, nargs="?")
    args = parser.parse_args()
    try:
        if args.mode == "serve":
            config = json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "relay.json").read_text())
            serve(config)
        else:
            payload = sys.stdin.buffer.read(MAX_REQUEST + 1)
            if len(payload) > MAX_REQUEST:
                raise ValueError("request_too_large")
            result = json_request(f"http://127.0.0.1:{args.port}/sync", json.loads(payload))
            print(json.dumps(result))
    except (OSError, URLError, ValueError, TypeError, KeyError):
        raise SystemExit("Mobocloud Telegram relay unavailable.") from None


if __name__ == "__main__":
    main()

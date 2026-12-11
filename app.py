"""Кафедральные заметки: OAuth2 (GitHub) + RBAC + защита от CSRF.

Весь сервер в одном файле. Разделы помечены кодами требований (O1…, R1…, C1…).
RBAC и CSRF написаны вручную, без сторонних библиотек.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import time
from urllib.parse import urlencode, urlsplit

import requests
from flask import Flask, abort, current_app, g, jsonify, redirect, render_template, request

if sys.version_info < (3, 12):
    raise RuntimeError("Проект рассчитан на Python 3.12+")

# ======================= Настройки (O4: секреты только из окружения) =======================

GITHUB = {
    "authorize": "https://github.com/login/oauth/authorize",
    "token": "https://github.com/login/oauth/access_token",
    "user": "https://api.github.com/user",
    "emails": "https://api.github.com/user/emails",
}
# Учебный провайдер mock_provider.py повторяет API GitHub на localhost:8000.
MOCK = {
    "authorize": "http://localhost:8000/login/oauth/authorize",
    "token": "http://localhost:8000/login/oauth/access_token",
    "user": "http://localhost:8000/user",
    "emails": "http://localhost:8000/user/emails",
}
SESSION_COOKIE = "sid"
SESSION_TIMEOUT = 30 * 60  # O6: 30 минут бездействия
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def load_config():
    config = {
        "CLIENT_ID": os.environ.get("CLIENT_ID"),
        "CLIENT_SECRET": os.environ.get("CLIENT_SECRET"),
        "ADMIN_EMAIL": os.environ.get("ADMIN_EMAIL", ""),
        "BASE_URL": os.environ.get("BASE_URL") or "http://localhost:5000",
        "DATABASE": os.environ.get("DATABASE") or "notes.db",
        "PROVIDER": MOCK if os.environ.get("USE_MOCK_PROVIDER") == "1" else GITHUB,
    }
    if not config["CLIENT_ID"] or not config["CLIENT_SECRET"]:
        raise RuntimeError("Задайте CLIENT_ID и CLIENT_SECRET в переменных окружения (.env)")
    return config


# ======================= База данных (R1) =======================

SCHEMA = """
CREATE TABLE IF NOT EXISTS roles (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS permissions (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id INTEGER NOT NULL REFERENCES roles(id),
    permission_id INTEGER NOT NULL REFERENCES permissions(id),
    PRIMARY KEY (role_id, permission_id));
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, github_id TEXT UNIQUE NOT NULL, email TEXT, name TEXT,
    role_id INTEGER NOT NULL REFERENCES roles(id));
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY, actor_id INTEGER NOT NULL, target_id INTEGER NOT NULL,
    old_role TEXT NOT NULL, new_role TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    sid_hash TEXT PRIMARY KEY, data TEXT NOT NULL, last_seen REAL NOT NULL);
"""

# Начальные данные. После первого запуска роли и разрешения живут только в БД.
START_ROLES = {
    "viewer": ["notes:read"],
    "editor": ["notes:read", "notes:create", "notes:update:own"],
    "admin": ["notes:read", "notes:create", "notes:update:own", "notes:delete:any",
              "users:read", "users:assign_role"],
}


def db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    for role, perms in START_ROLES.items():
        conn.execute("INSERT OR IGNORE INTO roles(name) VALUES (?)", (role,))
        for perm in perms:
            conn.execute("INSERT OR IGNORE INTO permissions(name) VALUES (?)", (perm,))
            conn.execute("INSERT OR IGNORE INTO role_permissions SELECT r.id, p.id "
                         "FROM roles r, permissions p WHERE r.name = ? AND p.name = ?", (role, perm))
    conn.commit()
    conn.close()


# ======================= Серверные сессии (O5, O6, O7) =======================
# В cookie лежит только случайный id сессии. Данные — в таблице sessions, id хранится как SHA-256.

def sid_hash(sid):
    return hashlib.sha256(sid.encode()).hexdigest()


def load_session():
    g.session, g.sid = {}, request.cookies.get(SESSION_COOKIE)
    if not g.sid:
        return
    row = db().execute("SELECT data, last_seen FROM sessions WHERE sid_hash = ?",
                       (sid_hash(g.sid),)).fetchone()
    if row and time.time() - row["last_seen"] <= SESSION_TIMEOUT:
        g.session = json.loads(row["data"])
    else:  # нет такой сессии или истёк тайм-аут (O6)
        drop_session()


def drop_session():
    """Удалить сессию на сервере (logout, тайм-аут, смена id при входе)."""
    if g.sid:
        db().execute("DELETE FROM sessions WHERE sid_hash = ?", (sid_hash(g.sid),))
        db().commit()
    g.session, g.sid = {}, None


def save_session(response):
    secure = request.is_secure or current_app.config["BASE_URL"].startswith("https://")
    if not g.get("session"):
        if request.cookies.get(SESSION_COOKIE):
            response.delete_cookie(SESSION_COOKIE, httponly=True, samesite="Lax", secure=secure)
        return response
    if not g.sid:
        g.sid = secrets.token_urlsafe(32)
    db().execute("INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)",
                 (sid_hash(g.sid), json.dumps(g.session), time.time()))
    db().commit()
    response.set_cookie(SESSION_COOKIE, g.sid, httponly=True, samesite="Lax", secure=secure)  # O5
    return response


# ======================= CSRF (C1–C4, C6) =======================

def csrf_token():
    """C1: токен на сессию, 32 байта (256 бит) из криптостойкого ГСЧ."""
    if "csrf" not in g.session:
        g.session["csrf"] = secrets.token_urlsafe(32)
    return g.session["csrf"]


def same_origin():
    """C6: Origin (или Referer, если Origin нет) должен совпадать с адресом сервиса."""
    def origin(url):
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}"
    expected = origin(current_app.config["BASE_URL"])
    if request.headers.get("Origin"):
        return request.headers["Origin"] == expected
    if request.headers.get("Referer"):
        return origin(request.headers["Referer"]) == expected
    return False


def check_csrf():
    if request.method not in UNSAFE_METHODS:  # C3: проверяются все изменяющие методы
        return
    if not same_origin():
        abort(403, "CSRF: запрос пришёл с чужого сайта")
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""  # C2
    expected = g.session.get("csrf", "")
    if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):  # C4
        abort(403, "CSRF: нет токена или токен неверный")


# ======================= RBAC (R2–R5) =======================
# Декоратор только записывает, что нужно эндпоинту. Проверяет всё одна функция check_access.

PUBLIC, LOGGED_IN = "public", "logged_in"


def require_permission(permission):
    def decorator(view):
        view.required = permission
        return view
    return decorator


def current_user():
    if "user" not in g:
        g.user = db().execute("SELECT * FROM users WHERE id = ?",
                              (g.session.get("user_id"),)).fetchone()
    return g.user


def permissions_of(role_id):
    rows = db().execute("SELECT p.name FROM role_permissions rp JOIN permissions p "
                        "ON p.id = rp.permission_id WHERE rp.role_id = ?", (role_id,))
    return {row["name"] for row in rows}


def role_name(role_id):
    return db().execute("SELECT name FROM roles WHERE id = ?", (role_id,)).fetchone()["name"]


def check_access():
    if request.endpoint in (None, "static"):
        return  # 404 / 405 обработает Flask; статика (app.js) открыта всем
    required = getattr(current_app.view_functions[request.endpoint], "required", None)
    if required is None:
        abort(403, "У эндпоинта не указано разрешение")  # R4: запрещено по умолчанию
    if required == PUBLIC:
        return
    user = current_user()
    if user is None:
        abort(401, "Нужно войти")  # R5
    if required != LOGGED_IN and required not in permissions_of(user["role_id"]):  # R3
        abort(403, f"Нет разрешения {required}")  # R5


# ======================= OAuth2 с GitHub (O1–O3) =======================

def http():
    return current_app.config.get("HTTP") or requests  # в тестах — фейковый провайдер


def github_login(code, verifier):
    """Обменять code на токен и получить пользователя. Токен дальше функции не уходит (O5)."""
    cfg, provider = current_app.config, current_app.config["PROVIDER"]
    resp = http().post(provider["token"], headers={"Accept": "application/json"}, timeout=10, data={
        "client_id": cfg["CLIENT_ID"], "client_secret": cfg["CLIENT_SECRET"], "code": code,
        "redirect_uri": cfg["BASE_URL"] + "/callback", "code_verifier": verifier})
    token = resp.json().get("access_token") if resp.status_code == 200 else None
    if not token:
        abort(502, "GitHub не выдал токен")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    profile = http().get(provider["user"], headers=headers, timeout=10).json()
    emails = http().get(provider["emails"], headers=headers, timeout=10).json()
    if "id" not in profile:
        abort(502, "GitHub не вернул профиль")
    email = next((e["email"] for e in emails if e.get("primary") and e.get("verified")), None)
    return str(profile["id"]), email, profile.get("name") or profile.get("login")


def save_user(github_id, email, name):
    user = db().execute("SELECT id FROM users WHERE github_id = ?", (github_id,)).fetchone()
    if user:
        db().execute("UPDATE users SET email = ?, name = ? WHERE id = ?", (email, name, user["id"]))
        db().commit()
        return user["id"]
    admin_email = current_app.config["ADMIN_EMAIL"].lower()
    role = "admin" if email and admin_email and email.lower() == admin_email else "viewer"
    cur = db().execute("INSERT INTO users(github_id, email, name, role_id) "
                       "SELECT ?, ?, ?, id FROM roles WHERE name = ?", (github_id, email, name, role))
    db().commit()
    return cur.lastrowid


# ======================= Приложение и маршруты =======================

def create_app(config=None):
    app = Flask(__name__)
    app.config.update(config or load_config())
    init_db(app.config["DATABASE"])

    # Порядок важен: сессия -> CSRF -> права доступа.
    app.before_request(load_session)
    app.before_request(check_csrf)
    app.before_request(check_access)
    app.after_request(save_session)
    app.teardown_appcontext(close_db)

    @app.context_processor
    def template_globals():
        user = current_user()
        return {"user": user, "csrf_token": csrf_token,
                "perms": permissions_of(user["role_id"]) if user else set(),
                "role": role_name(user["role_id"]) if user else None}

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(502)
    def error_page(err):
        return render_template("error.html", error=err), err.code

    @app.after_request
    def security_headers(response):
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response

    # ---------- вход и выход ----------

    @app.get("/")
    @require_permission(PUBLIC)
    def index():
        return render_template("index.html")

    @app.get("/login")
    @require_permission(PUBLIC)
    def login():
        g.session["state"] = secrets.token_urlsafe(32)  # O2
        g.session["verifier"] = secrets.token_urlsafe(64)  # O3
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(g.session["verifier"].encode()).digest()).rstrip(b"=").decode()
        params = {"client_id": app.config["CLIENT_ID"], "response_type": "code",
                  "redirect_uri": app.config["BASE_URL"] + "/callback", "scope": "read:user user:email",
                  "state": g.session["state"], "code_challenge": challenge,
                  "code_challenge_method": "S256"}
        return redirect(app.config["PROVIDER"]["authorize"] + "?" + urlencode(params))  # O1

    @app.get("/callback")
    @require_permission(PUBLIC)
    def callback():
        state = g.session.pop("state", "")  # state одноразовый
        verifier = g.session.pop("verifier", "")
        if not state or not hmac.compare_digest(state.encode(), request.args.get("state", "").encode()):
            abort(400, "Неверный state")  # O2
        if not request.args.get("code"):
            abort(400, "GitHub не вернул code")
        user_id = save_user(*github_login(request.args["code"], verifier))
        drop_session()  # O6: старый id сессии уничтожен, будет выдан новый
        g.session = {"user_id": user_id}
        csrf_token()
        return redirect("/notes")

    @app.post("/logout")
    @require_permission(LOGGED_IN)
    def logout():
        drop_session()  # O7
        return redirect("/", code=303)

    @app.get("/me")
    @require_permission(LOGGED_IN)
    def me():
        return render_template("me.html", permissions=sorted(permissions_of(current_user()["role_id"])))

    # ---------- заметки ----------

    def note_or_404(note_id):
        note = db().execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
        return note or abort(404, "Заметка не найдена")

    def note_fields(data):
        title, body = (data.get("title") or "").strip(), (data.get("body") or "").strip()
        if not title or len(title) > 200 or len(body) > 5000:
            abort(400, "Нужен заголовок (до 200 символов) и текст до 5000 символов")
        return title, body

    @app.get("/notes")
    @require_permission("notes:read")
    def notes():
        rows = db().execute("SELECT n.*, u.name AS author FROM notes n "
                            "JOIN users u ON u.id = n.owner_id ORDER BY n.id DESC").fetchall()
        return render_template("notes.html", notes=rows)

    @app.post("/notes")
    @require_permission("notes:create")
    def create_note():
        title, body = note_fields(request.form)
        db().execute("INSERT INTO notes(owner_id, title, body) VALUES (?, ?, ?)",
                     (current_user()["id"], title, body))
        db().commit()
        return redirect("/notes", code=303)

    @app.put("/notes/<int:note_id>")
    @require_permission("notes:update:own")
    def update_note(note_id):
        if note_or_404(note_id)["owner_id"] != current_user()["id"]:
            abort(403, "Можно редактировать только свои заметки")  # R6
        title, body = note_fields(request.get_json(silent=True) or {})
        db().execute("UPDATE notes SET title = ?, body = ? WHERE id = ?", (title, body, note_id))
        db().commit()
        return jsonify(ok=True)

    @app.delete("/notes/<int:note_id>")
    @require_permission("notes:delete:any")
    def delete_note(note_id):
        note_or_404(note_id)
        db().execute("DELETE FROM notes WHERE id = ?", (note_id,))
        db().commit()
        return jsonify(ok=True)

    # ---------- администрирование ----------

    @app.get("/admin/users")
    @require_permission("users:read")
    def admin_users():
        users = db().execute("SELECT u.*, r.name AS role FROM users u "
                             "JOIN roles r ON r.id = u.role_id ORDER BY u.id").fetchall()
        roles = [r["name"] for r in db().execute("SELECT name FROM roles ORDER BY id")]
        return render_template("admin_users.html", users=users, roles=roles)

    @app.post("/admin/users/<int:user_id>/role")
    @require_permission("users:assign_role")
    def assign_role(user_id):
        me = current_user()
        target = db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        new_role = db().execute("SELECT * FROM roles WHERE name = ?",
                                (request.form.get("role"),)).fetchone()
        if target is None or new_role is None:
            abort(404, "Нет такого пользователя или роли")
        # R7: нельзя лишить себя права назначать роли (проверяем разрешение, а не имя роли)
        if target["id"] == me["id"] and "users:assign_role" not in permissions_of(new_role["id"]):
            abort(403, "Нельзя снять роль администратора с самого себя")
        old_role = role_name(target["role_id"])
        db().execute("UPDATE users SET role_id = ? WHERE id = ?", (new_role["id"], user_id))
        db().execute("INSERT INTO audit_log(actor_id, target_id, old_role, new_role, created_at) "
                     "VALUES (?, ?, ?, ?, datetime('now'))", (me["id"], user_id, old_role, new_role["name"]))
        db().commit()
        return redirect("/admin/users", code=303)

    @app.get("/admin/audit")
    @require_permission("users:read")
    def admin_audit():
        rows = db().execute("SELECT a.*, actor.email AS actor, target.email AS target "
                            "FROM audit_log a JOIN users actor ON actor.id = a.actor_id "
                            "JOIN users target ON target.id = a.target_id ORDER BY a.id DESC").fetchall()
        return render_template("admin_audit.html", rows=rows)

    return app


if __name__ == "__main__":
    from dotenv import load_dotenv
    load_dotenv()
    create_app().run(host="localhost", port=5000)

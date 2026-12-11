"""Тесты на все требования. Имя теста начинается с кода требования.
GitHub заменён фейком (FakeGitHub), интернет не нужен. Запуск: pytest
"""
import base64
import hashlib
import re
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import app as notes_app

BASE = "http://localhost"
HERE = Path(__file__).parent


class FakeResponse:
    def __init__(self, status_code, data):
        self.status_code, self.data = status_code, data

    def json(self):
        return self.data


class FakeGitHub:
    """Фейковый GitHub: token endpoint проверяет client_secret и PKCE."""

    def __init__(self):
        self.codes, self.tokens, self.token_requests = {}, {}, []

    def approve(self, authorize_url, email):
        query = {k: v[0] for k, v in parse_qs(urlsplit(authorize_url).query).items()}
        code = secrets.token_urlsafe(8)
        self.codes[code] = (query, email)
        return code, query["state"]

    def post(self, url, data, headers, timeout):
        self.token_requests.append(data)
        query, email = self.codes.pop(data["code"], (None, None))
        verifier_hash = base64.urlsafe_b64encode(
            hashlib.sha256(data["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        if not query or data["client_secret"] != "secret" or verifier_hash != query["code_challenge"]:
            return FakeResponse(200, {"error": "bad_verification_code"})
        token = "gho_SECRET_" + secrets.token_hex(4)
        self.tokens[token] = email
        return FakeResponse(200, {"access_token": token})

    def get(self, url, headers, timeout):
        email = self.tokens[headers["Authorization"].removeprefix("Bearer ")]
        if url.endswith("/emails"):
            return FakeResponse(200, [{"email": "old@x.uz", "primary": False, "verified": True},
                                      {"email": email, "primary": True, "verified": True}])
        return FakeResponse(200, {"id": email, "login": email.split("@")[0], "name": email})


@pytest.fixture
def github():
    return FakeGitHub()


@pytest.fixture
def app(tmp_path, github):
    return notes_app.create_app({
        "CLIENT_ID": "client", "CLIENT_SECRET": "secret", "ADMIN_EMAIL": "boss@uni.uz",
        "BASE_URL": BASE, "DATABASE": str(tmp_path / "test.db"),
        "PROVIDER": notes_app.GITHUB, "HTTP": github, "TESTING": True})


def sql(app, query, *args):
    with app.app_context():
        conn = notes_app.db()
        rows = conn.execute(query, args).fetchall()
        conn.commit()
        return rows


def login(app, github, email, client=None):
    client = client or app.test_client()
    code, state = github.approve(client.get("/login").headers["Location"], email)
    assert client.get(f"/callback?code={code}&state={state}").status_code == 302
    return client


def set_role(app, email, role):
    sql(app, "UPDATE users SET role_id = (SELECT id FROM roles WHERE name = ?) WHERE email = ?", role, email)


def user_id(app, email):
    return sql(app, "SELECT id FROM users WHERE email = ?", email)[0][0]


def add_note(app, email, title="note"):
    sql(app, "INSERT INTO notes(owner_id, title, body) VALUES (?, ?, '')", user_id(app, email), title)
    return sql(app, "SELECT max(id) FROM notes")[0][0]


def token_of(client):
    return re.search(r'name="csrf-token" content="([^"]+)"', client.get("/me").get_data(as_text=True)).group(1)


def sid_of(client):
    cookie = client.get_cookie("sid")
    return cookie.value if cookie else None


def send(client, method, url, token=None, origin=BASE, **kwargs):
    headers = kwargs.pop("headers", {})
    if origin:
        headers["Origin"] = origin
    if token:
        headers["X-CSRF-Token"] = token
    return client.open(url, method=method, headers=headers, **kwargs)


@pytest.fixture
def user(app, github):
    """user('editor') -> (client, email, csrf_token)"""
    def make(role, email=None):
        email = email or f"{role}{secrets.token_hex(2)}@uni.uz"
        client = login(app, github, email)
        set_role(app, email, role)
        return client, email, token_of(client)
    return make


def count(app, table):
    return sql(app, f"SELECT COUNT(*) FROM {table}")[0][0]


# ============================== OAuth2 и сессии ==============================

def test_O1_login_redirects_to_github_and_callback_logs_in(app, github):
    location = app.test_client().get("/login").headers["Location"]
    assert location.startswith("https://github.com/login/oauth/authorize?")
    assert "response_type=code" in location and "client_secret" not in location
    client = login(app, github, "anna@uni.uz")
    assert "anna@uni.uz" in client.get("/me").get_data(as_text=True)


def test_O1_without_code_or_with_bad_code_no_login(app):
    client = app.test_client()
    state = parse_qs(urlsplit(client.get("/login").headers["Location"]).query)["state"][0]
    assert client.get(f"/callback?error=access_denied&state={state}").status_code == 400
    state = parse_qs(urlsplit(client.get("/login").headers["Location"]).query)["state"][0]
    assert client.get(f"/callback?code=fake&state={state}").status_code == 502
    assert client.get("/me").status_code == 401


def test_O2_state_is_random_and_wrong_state_gives_400(app, github):
    client = app.test_client()
    states = {parse_qs(urlsplit(client.get("/login").headers["Location"]).query)["state"][0]
              for _ in range(3)}
    assert len(states) == 3 and all(len(s) >= 43 for s in states)
    code, _ = github.approve(client.get("/login").headers["Location"], "a@uni.uz")
    assert client.get(f"/callback?code={code}&state=evil").status_code == 400
    assert github.token_requests == []  # обмен code даже не начинался


def test_O2_missing_or_reused_state_gives_400(app, github):
    client = app.test_client()
    assert client.get("/callback?code=x&state=y").status_code == 400  # /login не вызывали
    code, state = github.approve(client.get("/login").headers["Location"], "a@uni.uz")
    assert client.get(f"/callback?code={code}&state={state}").status_code == 302
    assert client.get(f"/callback?code={code}&state={state}").status_code == 400


def test_O3_pkce_s256(app, github):
    client = app.test_client()
    location = client.get("/login").headers["Location"]
    query = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
    assert query["code_challenge_method"] == "S256"
    login(app, github, "p@uni.uz", client)
    verifier = github.token_requests[-1]["code_verifier"]
    assert 43 <= len(verifier) <= 128


def test_O3_stolen_code_is_useless_without_verifier(app, github):
    victim, attacker = app.test_client(), app.test_client()
    code, _ = github.approve(victim.get("/login").headers["Location"], "victim@uni.uz")
    attacker_state = parse_qs(urlsplit(attacker.get("/login").headers["Location"]).query)["state"][0]
    assert attacker.get(f"/callback?code={code}&state={attacker_state}").status_code == 502
    assert attacker.get("/me").status_code == 401


def test_O4_secrets_only_from_environment(monkeypatch):
    monkeypatch.delenv("CLIENT_ID", raising=False)
    monkeypatch.delenv("CLIENT_SECRET", raising=False)
    with pytest.raises(RuntimeError):
        notes_app.load_config()
    monkeypatch.setenv("CLIENT_ID", "id")
    monkeypatch.setenv("CLIENT_SECRET", "from-env")
    monkeypatch.setenv("USE_MOCK_PROVIDER", "1")
    config = notes_app.load_config()
    assert config["CLIENT_SECRET"] == "from-env" and config["PROVIDER"] == notes_app.MOCK
    example = (HERE / ".env.example").read_text().split()
    assert example and all(line.endswith("=") for line in example)  # имена без значений
    assert ".env" in (HERE / ".gitignore").read_text().split()


def test_O5_cookie_flags(app, github):
    cookie = app.test_client().get("/login").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Secure" not in cookie
    https_cookie = app.test_client().get("/login", base_url="https://localhost").headers["Set-Cookie"]
    assert "Secure" in https_cookie


def test_O5_github_token_never_reaches_browser(app, github):
    client = app.test_client()
    code, state = github.approve(client.get("/login").headers["Location"], "t@uni.uz")
    response = client.get(f"/callback?code={code}&state={state}")
    assert "gho_" not in str(response.headers)
    for page in ("/", "/me", "/notes"):
        assert "gho_" not in client.get(page).get_data(as_text=True)
    assert all("gho_" not in row[0] for row in sql(app, "SELECT data FROM sessions"))


def test_O6_session_id_changes_on_login(app, github):
    client = app.test_client()
    location = client.get("/login").headers["Location"]
    old_sid = sid_of(client)
    code, state = github.approve(location, "f@uni.uz")
    client.get(f"/callback?code={code}&state={state}")
    assert sid_of(client) not in (None, old_sid)
    attacker = app.test_client()  # session fixation: старый id ничего не даёт
    attacker.set_cookie("sid", old_sid)
    assert attacker.get("/me").status_code == 401


def test_O6_session_expires_after_30_minutes_idle(app, github):
    client = login(app, github, "idle@uni.uz")
    sql(app, "UPDATE sessions SET last_seen = last_seen - 29 * 60")
    assert client.get("/me").status_code == 200  # 29 минут — сессия жива, таймер сброшен
    sql(app, "UPDATE sessions SET last_seen = last_seen - 31 * 60")
    assert client.get("/me").status_code == 401
    assert count(app, "sessions") == 0


def test_O7_logout_post_destroys_session(app, github):
    client = login(app, github, "bye@uni.uz")
    old_sid = sid_of(client)
    response = send(client, "POST", "/logout", data={"csrf_token": token_of(client)})
    assert response.status_code == 303 and count(app, "sessions") == 0
    replay = app.test_client()
    replay.set_cookie("sid", old_sid)
    assert replay.get("/me").status_code == 401


def test_O7_logout_get_or_without_token_is_rejected(app, github):
    client = login(app, github, "stay@uni.uz")
    assert client.get("/logout").status_code == 405
    assert send(client, "POST", "/logout").status_code == 403
    assert client.get("/me").status_code == 200


# ============================== RBAC ==============================

def test_R1_tables_and_matrix_in_db(app):
    tables = {r[0] for r in sql(app, "SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"users", "roles", "permissions", "role_permissions"} <= tables
    rows = sql(app, "SELECT r.name, p.name FROM role_permissions rp JOIN roles r ON r.id = rp.role_id "
                    "JOIN permissions p ON p.id = rp.permission_id")
    matrix = {}
    for role, perm in rows:
        matrix.setdefault(role, set()).add(perm)
    assert matrix == {role: set(perms) for role, perms in notes_app.START_ROLES.items()}


def test_R1_new_user_is_viewer_and_ADMIN_EMAIL_is_admin(app, github):
    assert "Роль: viewer" in login(app, github, "new@uni.uz").get("/me").get_data(as_text=True)
    assert "Роль: admin" in login(app, github, "BOSS@uni.uz").get("/me").get_data(as_text=True)


def test_R1_role_lives_in_db(app, github, user):
    client, email, _ = user("viewer")
    assert client.get("/notes").status_code == 200
    sql(app, "DELETE FROM role_permissions WHERE role_id = (SELECT id FROM roles WHERE name = 'viewer')")
    assert client.get("/notes").status_code == 403
    login(app, github, email)  # повторный вход не сбрасывает роль
    set_role(app, email, "editor")
    assert "Роль: editor" in login(app, github, email).get("/me").get_data(as_text=True)


MATRIX = [  # метод, путь, кому разрешено
    ("GET", "/notes", {"viewer", "editor", "admin"}),
    ("POST", "/notes", {"editor", "admin"}),
    ("PUT", "/notes/{own}", {"editor", "admin"}),
    ("DELETE", "/notes/{other}", {"admin"}),
    ("GET", "/admin/users", {"admin"}),
    ("POST", "/admin/users/{other_user}/role", {"admin"}),
    ("GET", "/admin/audit", {"admin"}),
]


@pytest.mark.parametrize("role", ["viewer", "editor", "admin"])
@pytest.mark.parametrize("method,path,allowed", MATRIX)
def test_R2_R5_every_role_on_every_endpoint(app, user, role, method, path, allowed):
    client, email, token = user(role)
    _, other, _ = user("viewer")
    url = path.format(own=add_note(app, email), other=add_note(app, other), other_user=user_id(app, other))
    if method == "PUT":
        response = send(client, method, url, token, json={"title": "t", "body": "b"})
    else:
        response = send(client, method, url, token, data={"title": "t", "body": "b", "role": "editor"})
    assert response.status_code in ((200, 303) if role in allowed else (403,))


def test_R2_all_endpoints_use_require_permission(app):
    for rule in app.url_map.iter_rules():
        if rule.endpoint != "static":
            assert getattr(app.view_functions[rule.endpoint], "required", None), rule


def test_R3_permissions_not_role_names(app, user):
    sql(app, "INSERT INTO roles(name) VALUES ('moderator')")
    sql(app, "INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p "
             "WHERE r.name = 'moderator' AND p.name IN ('notes:read', 'notes:delete:any')")
    client, _, token = user("moderator")
    _, other, _ = user("editor")
    assert send(client, "DELETE", f"/notes/{add_note(app, other)}", token).status_code == 200
    assert client.get("/admin/users").status_code == 403
    code = (HERE / "app.py").read_text(encoding="utf-8")
    assert not re.search(r"""role\w*\s*(==|!=)\s*["']""", code)  # нет `if role == "admin"`


def test_R4_endpoint_without_permission_is_closed(app, github):
    @app.get("/forgotten")
    def forgotten():  # разработчик забыл @require_permission
        return "secret"

    admin = login(app, github, "boss@uni.uz")
    assert admin.get("/forgotten").status_code == 403
    assert app.test_client().get("/static/app.js").status_code == 200


def test_R5_not_logged_in_401_no_rights_403(app, user):
    for url in ("/me", "/notes", "/admin/users", "/admin/audit"):
        assert app.test_client().get(url).status_code == 401
    client, _, token = user("viewer")
    assert send(client, "POST", "/notes", token, data={"title": "x"}).status_code == 403
    assert count(app, "notes") == 0


def test_R6_editor_cannot_edit_foreign_note(app, user):
    alice, alice_email, alice_token = user("editor")
    _, bob_email, _ = user("editor")
    bob_note = add_note(app, bob_email, "bob")
    response = send(alice, "PUT", f"/notes/{bob_note}", alice_token, json={"title": "hacked"})
    assert response.status_code == 403
    assert sql(app, "SELECT title FROM notes WHERE id = ?", bob_note)[0][0] == "bob"
    own = add_note(app, alice_email)
    assert send(alice, "PUT", f"/notes/{own}", alice_token, json={"title": "ok"}).status_code == 200


def test_R6_validation_and_missing_note(app, user):
    client, _, token = user("admin")
    assert send(client, "PUT", "/notes/999", token, json={"title": "x"}).status_code == 404
    assert send(client, "DELETE", "/notes/999", token).status_code == 404
    assert send(client, "POST", "/notes", token, data={"title": " "}).status_code == 400


def test_R7_admin_cannot_demote_self(app, user):
    client, email, token = user("admin")
    url = f"/admin/users/{user_id(app, email)}/role"
    assert send(client, "POST", url, token, data={"role": "viewer"}).status_code == 403
    assert "Роль: admin" in client.get("/me").get_data(as_text=True)
    assert send(client, "POST", url, token, data={"role": "admin"}).status_code == 303


def test_R7_role_change_is_written_to_audit_log(app, user):
    admin, admin_email, token = user("admin")
    _, target, _ = user("viewer")
    send(admin, "POST", f"/admin/users/{user_id(app, target)}/role", token, data={"role": "editor"})
    row = sql(app, "SELECT actor_id, target_id, old_role, new_role, created_at FROM audit_log")[-1]
    assert tuple(row)[:4] == (user_id(app, admin_email), user_id(app, target), "viewer", "editor")
    assert row[4]
    assert target in admin.get("/admin/audit").get_data(as_text=True)
    assert send(admin, "POST", "/admin/users/999/role", token, data={"role": "editor"}).status_code == 404


# ============================== CSRF ==============================

def test_C1_token_128_bits_random_per_session(app, github, user):
    tokens = [user("viewer")[2] for _ in range(3)]
    assert len(set(tokens)) == 3
    assert all(len(base64.urlsafe_b64decode(t + "==")) * 8 >= 128 for t in tokens)
    client = login(app, github, "same@uni.uz")
    first = token_of(client)
    assert token_of(client) == first  # стабилен в рамках сессии
    assert token_of(login(app, github, "same@uni.uz", client)) != first  # новый после входа


def test_C2_token_in_hidden_field_and_header(app, user):
    client, _, token = user("admin")
    for page in ("/", "/notes", "/admin/users"):
        assert f'name="csrf_token" value="{token}"' in client.get(page).get_data(as_text=True)
    assert send(client, "POST", "/notes", data={"title": "form", "csrf_token": token}).status_code == 303
    note = sql(app, "SELECT max(id) FROM notes")[0][0]
    assert send(client, "PUT", f"/notes/{note}", token, json={"title": "header"}).status_code == 200
    assert '"X-CSRF-Token"' in (HERE / "static" / "app.js").read_text()


@pytest.fixture
def unsafe_requests(app, user):
    client, email, token = user("admin")
    _, other, _ = user("viewer")
    note = add_note(app, email)
    return client, token, [
        ("POST", "/notes", {"data": {"title": "x"}}),
        ("PUT", f"/notes/{note}", {"json": {"title": "x"}}),
        ("PATCH", f"/notes/{note}", {}),
        ("DELETE", f"/notes/{note}", {}),
        ("POST", f"/admin/users/{user_id(app, other)}/role", {"data": {"role": "admin"}}),
        ("POST", "/logout", {}),
    ]


def snapshot(app):
    return [sql(app, f"SELECT * FROM {t}") for t in ("users", "notes", "audit_log", "role_permissions")]


def test_C3_unsafe_requests_without_valid_token_get_403(app, unsafe_requests):
    client, token, requests_list = unsafe_requests
    before = snapshot(app)
    for method, url, body in requests_list:
        assert send(client, method, url, **body).status_code == 403, (method, url)
        assert send(client, method, url, token="wrong" + token, **body).status_code == 403
    assert snapshot(app) == before
    assert client.get("/me").status_code == 200  # и выхода не случилось


def test_C4_tokens_compared_in_constant_time(app, user, monkeypatch):
    client, _, token = user("editor")
    calls = []
    real = notes_app.hmac.compare_digest
    monkeypatch.setattr(notes_app.hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    assert send(client, "POST", "/notes", "bad", data={"title": "x"}).status_code == 403
    assert send(client, "POST", "/notes", token, data={"title": "x"}).status_code == 303
    assert len(calls) == 2


def test_C5_get_changes_nothing(app, unsafe_requests):
    client, _, requests_list = unsafe_requests
    before = snapshot(app)
    for page in ("/", "/me", "/notes", "/admin/users", "/admin/audit"):
        assert client.get(page).status_code == 200
    for _, url, _ in requests_list:
        client.get(url)  # GET на изменяющие адреса -> 405
    assert client.get("/logout").status_code == 405
    assert snapshot(app) == before
    for rule in app.url_map.iter_rules():
        assert not ("GET" in rule.methods and rule.methods & notes_app.UNSAFE_METHODS), rule


def test_C6_foreign_origin_or_referer_is_rejected(app, user):
    client, _, token = user("editor")
    for origin in ("http://localhost:8081", "http://evil.com", "null"):
        assert send(client, "POST", "/notes", token, origin=origin, data={"title": "x"}).status_code == 403
    assert send(client, "POST", "/notes", token, origin=None, data={"title": "x"}).status_code == 403
    referer = {"Referer": "http://localhost:8081/attacker.html"}
    assert send(client, "POST", "/notes", token, origin=None, headers=referer, data={"title": "x"}).status_code == 403
    good = {"Referer": BASE + "/notes"}
    assert send(client, "POST", "/notes", token, origin=None, headers=good, data={"title": "ok"}).status_code == 303
    assert count(app, "notes") == 1


def test_C6_attacker_html_forms_are_blocked(app, user):
    client, _, _ = user("admin")
    _, victim, _ = user("viewer")
    html = (HERE / "attacker" / "attacker.html").read_text(encoding="utf-8")
    forms = re.findall(r'action="http://localhost:5000(/[^"]*)"(.*?)</form>', html, re.S)
    assert len(forms) >= 3
    before = snapshot(app)
    for path, body in forms:
        fields = dict(re.findall(r'name="([^"]+)" value="([^"]*)"', body))
        path = re.sub(r"/users/\d+/", f"/users/{user_id(app, victim)}/", path)
        response = client.post(path, data=fields, headers={"Origin": "http://localhost:8081"})
        assert response.status_code == 403 and "CSRF" in response.get_data(as_text=True)
    assert snapshot(app) == before

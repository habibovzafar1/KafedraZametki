"""Учебная копия GitHub OAuth на localhost:8000 — чтобы на защите войти под разными
пользователями без второго аккаунта GitHub. Для работы сервиса не обязателен.

Запуск: python mock_provider.py, а в .env поставить USE_MOCK_PROVIDER=1.
"""
import base64
import hashlib
import secrets
from urllib.parse import urlencode

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template_string, request

load_dotenv()
app = Flask(__name__)
codes, tokens = {}, {}

PAGE = """<!doctype html><meta charset="utf-8"><h1>Учебный «GitHub»</h1>
<form method="post">{% for k, v in args.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
<p>Email: <input name="email" value="admin@example.com"></p><button>Войти</button></form>"""


@app.route("/login/oauth/authorize", methods=["GET", "POST"])
def authorize():
    if request.method == "GET":
        return render_template_string(PAGE, args=request.args)
    code, email = secrets.token_urlsafe(16), request.form["email"]
    codes[code] = {"challenge": request.form["code_challenge"], "email": email}
    return redirect(request.form["redirect_uri"] + "?" +
                    urlencode({"code": code, "state": request.form["state"]}))


@app.post("/login/oauth/access_token")
def access_token():
    grant = codes.pop(request.form.get("code"), None)
    verifier = request.form.get("code_verifier", "").encode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=").decode()
    if not grant or grant["challenge"] != challenge:  # проверка PKCE, как у настоящего провайдера
        return jsonify(error="bad_verification_code")
    token = secrets.token_urlsafe(16)
    tokens[token] = grant["email"]
    return jsonify(access_token=token)


def email_of_request():
    return tokens.get(request.headers.get("Authorization", "").removeprefix("Bearer "))


@app.get("/user")
def user():
    email = email_of_request()
    return jsonify(id=email, login=email.split("@")[0], name=email)


@app.get("/user/emails")
def emails():
    return jsonify([{"email": email_of_request(), "primary": True, "verified": True}])


if __name__ == "__main__":
    app.run(host="localhost", port=8000)

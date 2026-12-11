# Кафедральные заметки

Лабораторная работа: лёгкий веб-сервер с OAuth2 (GitHub), RBAC и защитой от CSRF.
Python 3.12 (проверено на 3.12), Flask, SQLite. Весь сервер — один файл `app.py` (~340 строк кода).
RBAC и CSRF написаны вручную, без сторонних библиотек.

## Файлы

| Файл | Что внутри |
| --- | --- |
| `app.py` | весь сервер: настройки, БД, сессии, CSRF, RBAC, OAuth2, страницы |
| `templates/` | HTML-страницы без стилей |
| `static/app.js` | отправка PUT/DELETE с заголовком `X-CSRF-Token` |
| `test_app.py` | 52 теста на все требования (GitHub заменён фейком) |
| `attacker/attacker.html` | страница злоумышленника для демонстрации CSRF |
| `mock_provider.py` | необязательная учебная копия GitHub OAuth для входа под разными пользователями |
| `REPORT.md` | отчёт: схема OAuth2, модель RBAC, защита от CSRF |

## Запуск

```bash
python3.12 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

1. На GitHub: Settings → Developer settings → OAuth Apps → New OAuth App.
   Homepage URL `http://localhost:5000`, Authorization callback URL `http://localhost:5000/callback`.
2. Заполните `.env`:

```env
CLIENT_ID=<Client ID из GitHub>
CLIENT_SECRET=<Client secret из GitHub>
ADMIN_EMAIL=<ваш основной email на GitHub — станет первым администратором>
USE_MOCK_PROVIDER=
```

3. `python app.py` и откройте http://localhost:5000

### Вход под двумя ролями без второго аккаунта GitHub

В `.env` поставьте `USE_MOCK_PROVIDER=1`, `ADMIN_EMAIL=admin@example.com`, а `CLIENT_ID` и `CLIENT_SECRET` — любые.
Запустите `python mock_provider.py` (терминал 1) и `python app.py` (терминал 2).
Войдите как `admin@example.com`, в приватном окне — как `student@example.com`, и назначьте
второму роль `editor` на странице «Пользователи».

### Демонстрация CSRF-атаки

```bash
cd attacker && python -m http.server 8081
```

Войдите в сервис, откройте http://localhost:8081/attacker.html и нажмите кнопки — все атаки получают 403.

## Тесты

```bash
pytest                                         # 52 теста, интернет не нужен
pytest --cov=app --cov-report=term-missing     # отчёт о покрытии
```

Покрытие строк `app.py` — около 99%.

## Требования и трассировка

Реализованы все 20 требований: O1–O7, R1–R7, C1–C6.

| Код | Где в `app.py` | Тест в `test_app.py` |
| --- | --- | --- |
| O1 | `login`, `callback`, `github_login` | `test_O1_login_redirects_to_github_and_callback_logs_in`, `test_O1_without_code_or_with_bad_code_no_login` |
| O2 | `login` (`secrets.token_urlsafe`), `callback` (проверка, 400) | `test_O2_state_is_random_and_wrong_state_gives_400`, `test_O2_missing_or_reused_state_gives_400` |
| O3 | `login` (`code_challenge`, S256), `github_login` (`code_verifier`) | `test_O3_pkce_s256`, `test_O3_stolen_code_is_useless_without_verifier` |
| O4 | `load_config`, `.env.example`, `.gitignore` | проверяется вручную; плюс `test_O4_secrets_only_from_environment` |
| O5 | `save_session` (флаги cookie), `github_login` (токен не сохраняется) | `test_O5_cookie_flags`, `test_O5_github_token_never_reaches_browser` |
| O6 | `callback` → `drop_session`, `load_session` (30 минут) | `test_O6_session_id_changes_on_login`, `test_O6_session_expires_after_30_minutes_idle` |
| O7 | `logout` → `drop_session` | `test_O7_logout_post_destroys_session`, `test_O7_logout_get_or_without_token_is_rejected` |
| R1 | `SCHEMA`, `init_db`, `save_user` | `test_R1_tables_and_matrix_in_db`, `test_R1_new_user_is_viewer_and_ADMIN_EMAIL_is_admin`, `test_R1_role_lives_in_db` |
| R2 | `require_permission`, `check_access` | `test_R2_R5_every_role_on_every_endpoint` (21 случай), `test_R2_all_endpoints_use_require_permission` |
| R3 | `check_access`, `permissions_of`, `assign_role` | `test_R3_permissions_not_role_names` |
| R4 | `check_access` (нет разрешения → 403) | `test_R4_endpoint_without_permission_is_closed` |
| R5 | `check_access` (401 / 403) | `test_R5_not_logged_in_401_no_rights_403`, `test_R2_R5_every_role_on_every_endpoint` |
| R6 | `update_note` (проверка владельца) | `test_R6_editor_cannot_edit_foreign_note`, `test_R6_validation_and_missing_note` |
| R7 | `assign_role` (запрет самопонижения, `audit_log`), `admin_audit` | `test_R7_admin_cannot_demote_self`, `test_R7_role_change_is_written_to_audit_log` |
| C1 | `csrf_token` (256 бит, `secrets`), `callback` (новый токен) | `test_C1_token_128_bits_random_per_session` |
| C2 | `check_csrf`, шаблоны, `static/app.js` | `test_C2_token_in_hidden_field_and_header` |
| C3 | `check_csrf`, `UNSAFE_METHODS` | `test_C3_unsafe_requests_without_valid_token_get_403` |
| C4 | `check_csrf` (`hmac.compare_digest`) | `test_C4_tokens_compared_in_constant_time` |
| C5 | только `POST/PUT/DELETE` меняют данные | `test_C5_get_changes_nothing` |
| C6 | `same_origin`, `attacker/attacker.html` | `test_C6_foreign_origin_or_referer_is_rejected`, `test_C6_attacker_html_forms_are_blocked` |

## Эндпоинты

| Метод и путь | Разрешение | CSRF |
| --- | --- | --- |
| `GET /` | — | нет |
| `GET /login` | — | нет |
| `GET /callback` | — | state |
| `POST /logout` | вошедший пользователь | да |
| `GET /me` | вошедший пользователь | нет |
| `GET /notes` | `notes:read` | нет |
| `POST /notes` | `notes:create` | да |
| `PUT /notes/{id}` | `notes:update:own` + владелец | да |
| `DELETE /notes/{id}` | `notes:delete:any` | да |
| `GET /admin/users` | `users:read` | нет |
| `POST /admin/users/{id}/role` | `users:assign_role` | да |
| `GET /admin/audit` | `users:read` | нет |

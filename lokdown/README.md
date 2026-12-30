# Django Lokdown

A reusable Django package providing Two-Factor Authentication (2FA) with TOTP, WebAuthn passkeys, JWT APIs, optional user API keys, enhanced Django admin integration, and optional social login (django-allauth).

**Deep-dive authentication workflows:** [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md)

---

## Table of contents

- [Overview](#overview)
- [Features](#features)
- [Installation](#installation)
- [Project structure](#project-structure)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [API reference](#api-reference)
- [Password login and 2FA](#password-login-and-2fa)
- [Sessions and devices](#sessions-and-devices)
- [User API keys](#user-api-keys)
- [Social login (OAuth)](#social-login-oauth)
- [Local development (example project)](#local-development-example-project)
- [Django admin](#django-admin)
- [Models](#models)
- [Management commands](#management-commands)
- [Customization](#customization)
- [Security](#security)
- [System checks](#system-checks)
- [Dependencies](#dependencies)
- [License, contributing, and support](#license-contributing-and-support)

---

## Overview

Django Lokdown supports two primary second-factor methods:

1. **TOTP** — compatible with Google Authenticator, Authy, and similar apps
2. **WebAuthn passkeys** — YubiKeys, Apple Keychain, Google Password Manager, Windows Hello, and other FIDO2/WebAuthn authenticators

Optional **social login** (Google, GitHub, etc.) via django-allauth can be added as a first-factor sign-in path alongside password + JWT APIs. OAuth helpers are documented in OpenAPI under `/api/auth/oauth/*`. Credentials are configured in Django admin (**Social applications**), not environment variables.

Lokdown works **without** allauth in `INSTALLED_APPS`; `python manage.py check` does not require it.

---

## Features

- **TOTP (Time-based One-Time Password)**: Compatible with authenticator apps
- **WebAuthn Passkeys**: Modern passwordless authentication
- **Backup Codes**: One-time use backup codes for account recovery
- **Rate Limiting**: Strict rate limiting for backup codes and failed attempts
- **JWT APIs**: Password login, 2FA verify, token refresh via DRF
- **Sessions**: Users see where they are signed in, and signing a device out takes effect at once
- **Device approval**: Sign in on a new device with a QR or short code approved from a signed-in one
- **Remembered devices**: Skip only the two-factor step on a trusted device, for a limited number of days
- **User API keys**: Optional per-user API keys (hashed at rest, shown once) for machine-to-machine auth alongside JWT
- **Admin Dashboard**: Security monitoring with dark mode support
- **Admin 2FA**: Streamlined one-click TOTP/passkey setup and verification for staff
- **CLI Tools**: Security audit and management commands
- **Social login (django-allauth)**: SPA-friendly OAuth middleware, email-based usernames, OpenAPI-documented `/api/auth/oauth/*` helpers

---

## Installation

### Install in your Django project (PyPI)

```bash
pip install django-lokdown
```

```python
# settings.py
INSTALLED_APPS = [
    # ...
    "lokdown",
]
```

```python
# urls.py
from django.urls import path, include
from lokdown.urls import override_admin_urls

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/", include("lokdown.urls")),
]

urlpatterns = override_admin_urls(urlpatterns)
```

```bash
python manage.py migrate
```

Configure WebAuthn settings (see [Configuration](#configuration)). Optional OAuth: see [Social login](#social-login-oauth).

### Requirements

Python 3.13+ and Django 6.0.11+. Everything else is installed with the package; see `pyproject.toml` for minimum versions.

---

## Project structure

```
django-lokdown/
├── lokdown/               # Pip package (published to PyPI)
│   ├── admin.py           # Django admin interface
│   ├── admin_auth.py      # Admin authentication logic
│   ├── socialauth/        # Optional django-allauth helpers
│   ├── urls.py            # API routes + override_admin_urls()
│   ├── control/           # Authentication controllers
│   ├── authentication.py  # DRF API key authentication class
│   ├── helpers/           # TOTP, passkey, session, backup code helpers
│   ├── docs/              # AUTHENTICATION.md (detailed workflows)
│   └── templates/         # Admin 2FA HTML templates
├── example/               # Local dev/test Django project (not published)
│   ├── devsite/           # Example settings and URLs
│   └── manage.py
├── manage.py              # Forwards to example/manage.py
└── pyproject.toml
```

---

## Quick start

### Basic lokdown setup

1. Add `lokdown` to `INSTALLED_APPS`
2. Include `path("api/", include("lokdown.urls"))`
3. Call `override_admin_urls(urlpatterns)` if using admin 2FA
4. Set `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME`, `WEBAUTHN_ORIGINS`
5. Run `python manage.py migrate`

### Login flow (password + optional 2FA)

```bash
# 1. Login
curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "user", "password": "pass"}'

# 2. If requires_2fa, verify
curl -X POST http://localhost:8000/api/auth/verify \
  -H "Content-Type: application/json" \
  -d '{"session_id": "<id>", "totp_token": "123456"}'
```

See [Password login and 2FA](#password-login-and-2fa) and [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) for full request/response shapes.

---

## Configuration

### Required settings

```python
# WebAuthn
WEBAUTHN_RP_ID = "localhost"          # Your domain / rpId
WEBAUTHN_RP_NAME = "Your App Name"
WEBAUTHN_ORIGINS = ["http://localhost:8000"]

# Production security
SECURE_SSL_REDIRECT = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_SECURE = not DEBUG
```

### Feature flags (disabled by default)

Lokdown ships with optional capabilities turned off. Enable only what your project needs:

```python
LOKDOWN_TOTP_ENABLED = True        # TOTP enrollment and login (backup codes on TOTP setup)
LOKDOWN_PASSKEY_ENABLED = True     # WebAuthn passkey enrollment and login (no backup codes on passkey setup)
LOKDOWN_API_KEYS_ENABLED = True    # User API key management and DRF authentication
LOKDOWN_SOCIALAUTH_ENABLED = True  # OAuth / social account login (requires django-allauth)
LOKDOWN_DEVICE_APPROVAL_ENABLED = True  # sign in on a new device by approving it from another
LOKDOWN_DEVICE_KEY_ENABLED = True  # let a saved device sign in with its own key
LOKDOWN_ALLOW_PUBLIC_REGISTRATION = True  # allow allauth email/OAuth signup (default False)
```

When a feature is disabled:

- **Enrollment** endpoints return **403** (e.g. `POST /api/auth/2fa/setup/totp`).
- **Login** for users who already enrolled keeps working (TOTP, passkey, backup codes).
- **Social auth** OAuth helpers return **403**; middleware and provider resolution return no providers.
- **Public registration** (email/password and OAuth signup via allauth) is blocked when `LOKDOWN_ALLOW_PUBLIC_REGISTRATION` is `False`; existing users can still log in.
- **`GET /api/auth/2fa/status`** includes `totp_available` and `passkey_available` so clients know what can be enrolled.

If `ADMIN_2FA_REQUIRED = True`, enable at least one of `LOKDOWN_TOTP_ENABLED` or `LOKDOWN_PASSKEY_ENABLED` so staff can enroll (`lokdown.W005`).

### Optional 2FA settings

```python
ADMIN_2FA_REQUIRED = True
BACKUP_CODE_RATE_LIMIT = 10
TWOFA_SESSION_TIMEOUT = 10
BACKUP_CODES_COUNT = 8
BACKUP_CODE_LENGTH = 10
```

### Optional API key settings

API keys are **disabled by default**. They authenticate as the owning user on your protected endpoints but do **not** replace password login or JWT issuance.

```python
LOKDOWN_API_KEYS_ENABLED = True
LOKDOWN_API_KEY_MAX_LIFESPAN_DAYS = 365       # optional cap; None = no cap
LOKDOWN_API_KEY_ALLOW_INDEFINITE = True       # allow keys with no expiry
LOKDOWN_API_KEY_PREFIX = "lk_"                # key prefix (default lk_)
LOKDOWN_API_KEY_AUTH_SCHEME = "Api-Key"       # Authorization scheme
```

Add the authentication class so clients can call your APIs with an API key:

```python
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "lokdown.authentication.LokdownJWTAuthentication",
        "lokdown.authentication.LokdownApiKeyAuthentication",
    ],
}
```

Clients send `Authorization: Api-Key lk_<prefix>.<secret>`. Key management endpoints (`GET`/`POST /api/auth/api-keys`, `DELETE /api/auth/api-keys/<id>`) require a JWT from password login. See [User API keys](#user-api-keys).

### Environment variable reference

| Variable | Default | Description |
|----------|---------|-------------|
| `WEBAUTHN_RP_ID` | `localhost` | Domain for WebAuthn |
| `WEBAUTHN_RP_NAME` | `Your App Name` | Application name |
| `WEBAUTHN_ORIGIN` / `WEBAUTHN_ORIGINS` | — | Allowed WebAuthn origins |
| `BACKUP_CODE_RATE_LIMIT` | `10` | Backup code attempts per minute |
| `TWOFA_SESSION_TIMEOUT` | `10` | 2FA session timeout (minutes) |
| `BACKUP_CODES_COUNT` | `8` | Number of backup codes |
| `BACKUP_CODE_LENGTH` | `10` | Backup code length |
| `ADMIN_2FA_REQUIRED` | `False` | Require 2FA for admin users |
| `LOKDOWN_TOTP_ENABLED` | `False` | Enable TOTP enrollment and login |
| `LOKDOWN_PASSKEY_ENABLED` | `False` | Enable passkey enrollment and login |
| `LOKDOWN_SOCIALAUTH_ENABLED` | `False` | Enable OAuth / social account login |
| `LOKDOWN_ALLOW_PUBLIC_REGISTRATION` | `False` | Allow allauth email/password and OAuth signup |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | — | Comma-separated CSRF trusted origins |
| `SOCIALACCOUNT_LOGIN_AUTO_REDIRECT_PROVIDER` | — | Skip `/accounts/login/` HTML (`google`, `github`, …) |
| `LOKDOWN_API_KEYS_ENABLED` | `False` | Enable API key generation and authentication |
| `LOKDOWN_API_KEY_MAX_LIFESPAN_DAYS` | `None` | Maximum allowed key lifespan in days |
| `LOKDOWN_API_KEY_ALLOW_INDEFINITE` | `True` | Allow keys with no expiry |
| `LOKDOWN_API_KEY_PREFIX` | `lk_` | Prefix for generated keys |
| `LOKDOWN_API_KEY_AUTH_SCHEME` | `Api-Key` | Authorization header scheme |
| `LOKDOWN_ACCEPT_UNTRACKED_TOKENS` | `True` | Accept JWTs issued before session tracking |
| `LOKDOWN_SESSION_LAST_SEEN_INTERVAL` | `300` | Minimum seconds between "last seen" writes |
| `LOKDOWN_REVOKE_SESSIONS_ON_CREDENTIAL_CHANGE` | `True` | Sign out everywhere on password change or two-factor reset |
| `LOKDOWN_SECURITY_CHANGE_REQUIRES_2FA` | `True` | Need a fresh check to change two-factor methods |
| `LOKDOWN_DEVICE_APPROVAL_ENABLED` | `False` | Enable device approval |
| `LOKDOWN_DEVICE_APPROVAL_TIMEOUT` | `120` | Seconds a code stays valid |
| `LOKDOWN_DEVICE_APPROVAL_URL` | — | Your approval page, opened by the QR code |
| `LOKDOWN_DEVICE_APPROVAL_RATE_LIMIT` | `10/m` | Limit on creating and on entering codes |
| `LOKDOWN_DEVICE_APPROVAL_REQUIRE_VERIFICATION` | `False` | Need a fresh check as well as the matching number |
| `LOKDOWN_REMEMBER_DEVICE_DAYS` | `30` | Days a device may skip two-factor, or a saved device may go unused; `0` turns both off |
| `LOKDOWN_DEVICE_KEY_ENABLED` | `False` | Let a saved device sign in with its own key |
| `LOKDOWN_DEVICE_KEY_ALLOW_STAFF` | `False` | Let staff do so while `ADMIN_2FA_REQUIRED` is on |
| `LOKDOWN_DEVICE_KEY_RATE_LIMIT` | `10/m` | Limit on signing in with a key, by IP address |
| `LOKDOWN_REMEMBER_DEVICE_COOKIE_NAME` | `lokdown_device` | Cookie name |
| `LOKDOWN_REMEMBER_DEVICE_COOKIE_SAMESITE` | `Lax` | Use `None` when the web app is on another site |
| `LOKDOWN_REMEMBER_DEVICE_COOKIE_SECURE` | `not DEBUG` | Send the cookie over HTTPS only |

### REST Framework and JWT (example defaults)

```python
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "lokdown.authentication.LokdownJWTAuthentication",
        "lokdown.authentication.LokdownApiKeyAuthentication",
    ],
}

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(days=1),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=5),
    "ROTATE_REFRESH_TOKENS": True,
}
```

---

## API reference

Full workflow documentation: **[docs/AUTHENTICATION.md](docs/AUTHENTICATION.md)**

Prefix paths with `/api/` when included as `path("api/", include("lokdown.urls"))`.

| Area | Paths |
|------|--------|
| Login | `auth/login`, `auth/verify`, `auth/token`, `auth/token/verify` |
| OAuth (OpenAPI tag **OAuth**) | `auth/oauth/providers`, `auth/oauth/<provider>/login`, `auth/oauth/callback` |
| TOTP setup | `auth/2fa/setup/totp`, `auth/2fa/verify/totp` |
| Passkey | `auth/2fa/passkey/setup`, `auth/2fa/passkey/verify`, `auth/2fa/passkey/options` |
| Backup / status | `auth/2fa/verify/backup`, `auth/2fa/status`, `auth/2fa/disable` |
| Sessions | `auth/sessions`, `auth/sessions/count`, `auth/sessions/<id>`, `auth/sessions/revoke-others`, `auth/remembered-devices/<id>` |
| Fresh check | `auth/confirm`, `auth/confirm/passkey` |
| Device approval | `auth/device/start`, `auth/device/status`, `auth/device/lookup`, `auth/device/<id>/approve`, `auth/device/<id>/deny` |
| API keys (OpenAPI tag **API Keys**) | `auth/api-keys`, `auth/api-keys/<id>` |

Allauth headless (`/_allauth/browser/v1/*`) is not in lokdown OpenAPI; use it for provider discovery and OAuth start, then **OAuth** API helpers for the JWT bridge.

OpenAPI schema in the example project: `example/api_schema.json` — regenerate with `python manage.py spectacular --file api_schema.json`.

---

## Password login and 2FA

### Login initiation

**`POST /api/auth/login`**

```json
{ "username": "your_username", "password": "your_password" }
```

**No 2FA:**

```json
{
  "access_token": "<jwt>",
  "refresh_token": "<jwt>",
  "requires_2fa": false
}
```

**2FA required:**

```json
{
  "session_id": "<uuid>",
  "requires_2fa": true,
  "totp_enabled": true,
  "passkey_enabled": true
}
```

### 2FA verification

**`POST /api/auth/verify`**

```json
{ "session_id": "<uuid>", "totp_token": "123456" }
```

```json
{ "session_id": "<uuid>", "passkey_response": { "id": "...", "response": { ... } } }
```

```json
{ "session_id": "<uuid>", "backup_code": "ABC123DEF4" }
```

### 2FA setup

| Endpoint | Purpose |
|----------|---------|
| `POST /api/auth/2fa/setup/totp` | QR code + secret |
| `POST /api/auth/2fa/verify/totp` | Confirm TOTP; returns backup codes |
| `POST /api/auth/2fa/passkey/setup` | WebAuthn registration options |
| `POST /api/auth/2fa/passkey/verify` | Complete passkey registration |
| `GET /api/auth/2fa/status` | Current 2FA state |
| `POST /api/auth/2fa/disable` | Disable all 2FA methods |

On an account that already has two-factor, adding or removing a method needs a [fresh check](#fresh-check-for-security-changes) first.

### Passkey frontend example

```javascript
const options = await fetch("/api/auth/2fa/passkey/setup", {
  method: "POST",
  headers: { Authorization: "Bearer " + token },
}).then((r) => r.json());

const credential = await navigator.credentials.create({ publicKey: options });

await fetch("/api/auth/2fa/passkey/verify", {
  method: "POST",
  headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
  body: JSON.stringify({
    session_id: options.session_id,
    passkey_response: credential,
  }),
});
```

### Supported passkey authenticators

- **Hardware:** YubiKey, Feitian, Solo, Titan, any FIDO2 key
- **Platform:** Apple Keychain, Google Password Manager, Windows Hello, Touch ID, Face ID
- **Browsers:** Chrome 67+, Firefox 60+, Safari 13+, Edge 18+

---

## Sessions and devices

### Setup

Use lokdown's JWT class so that signing a device out takes effect at once. It costs no extra query compared with SimpleJWT's own class. Without it, a signed-out device keeps access until its access token expires (`lokdown.W007`).

```python
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["lokdown.authentication.LokdownJWTAuthentication"],
}
```

Add the middleware so that browser sign-ins (Django admin and social) end when their session is revoked (`lokdown.W009`):

```python
MIDDLEWARE = [
    # ...
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "lokdown.middleware.UserSessionMiddleware",
    # ...
]
```

### Sessions

`GET /api/auth/sessions` lists API, Django admin, and other browser sign-ins with device name, IP address, and last activity. It marks the current session and includes the count and remembered devices. Sign one out with `DELETE /api/auth/sessions/<id>`, or all others with `POST /api/auth/sessions/revoke-others`. In Python, call `count_active_sessions(user)` from `lokdown.helpers.user_session_helper`.

Clients can send `device_name` when signing in to choose the name shown.

A password change signs the user out everywhere. To keep the current session in your own password view:

```python
from lokdown.helpers.user_session_helper import get_current_session, keep_session

with keep_session(get_current_session(request)):
    request.user.set_password(new_password)
    request.user.save()
```

Things to know:

- `QuerySet.update(password=...)` skips Django signals, so it does not sign anyone out. Save the user instead.
- A password change also ends the browser session that made it, even if the view calls `update_session_auth_hash()`.
- The IP address comes from `X-Forwarded-For` when present. Make sure your proxy overwrites that header, or clients can fake it.
- Signing out of a browser does not end JWTs already issued from that sign-in. They stay in the list and can be revoked.

### Remember this device

Send `"remember_device": true` with the two-factor step. The next password sign-in from that device skips two-factor. The password is always required, and staff are never remembered while `ADMIN_2FA_REQUIRED` is on.

Browsers get an HTTP-only cookie. A web app on another origin must send credentials. Native apps send `"remember_device_transport": "body"`, keep the returned `device_token` in secure storage, and send it as `X-Lokdown-Device` when signing in.

### Saved devices

Off unless `LOKDOWN_DEVICE_KEY_ENABLED = True`. A saved device signs in with a key of its own, without the password or second factor. It suits native apps that can keep the key behind a face or fingerprint. The server can't check that they do, so only save devices from apps you trust.

1. After any sign-in, the app calls `POST /api/auth/device-key` and keeps the returned `device_key`. More than 10 minutes after the sign-in this needs a fresh check (`POST auth/confirm`).
2. Later, it sends the key to `POST /api/auth/device-key/sign-in`. The answer has tokens and the next `device_key`, which replaces the one that was sent.

- **Old keys.** Each key works once, apart from a minute for a retry when the answer got lost. Using an older one means there is a copy: the device is cancelled and signed out, and a `device_key_reused` security event is written.
- **How long.** `LOKDOWN_REMEMBER_DEVICE_DAYS`, counted from the last use.
- **When it ends.** A password change, a two-factor reset, signing the device out from the session list, or `DELETE /api/auth/remembered-devices/<id>`. The list shows saved devices with `"signs_in": true`.
- **Staff** can't use it while `ADMIN_2FA_REQUIRED` is on, unless `LOKDOWN_DEVICE_KEY_ALLOW_STAFF = True`. Django admin keeps its own sign-in either way.

### Device approval

Off unless `LOKDOWN_DEVICE_APPROVAL_ENABLED = True`.

1. The new device calls `auth/device/start`, shows the code and QR image, and keeps `device_secret` private.
2. The signed-in device sends the code to `auth/device/lookup` and shows the new device's name, IP address, and time.
3. The new device checks `auth/device/status` every few seconds. Once the request is opened it receives `match_number` and shows it.
4. The user types that number on the signed-in device, which calls `auth/device/<id>/approve`. One wrong number ends the request.
5. The next status check returns the tokens, once, with the `username`. Show it, so people notice if they were signed in to someone else's account.

Set `LOKDOWN_DEVICE_APPROVAL_URL` so a phone camera can open your approval page. The code is added as `?code=`, or put `{code}` where you want it.

Matching numbers stops people being tricked into approving a stranger's device. It does not stop someone who already holds a stolen access token, because they see both screens. Set `LOKDOWN_DEVICE_APPROVAL_REQUIRE_VERIFICATION = True` to also ask for a two-factor code, or the password for users without two-factor.

#### Starting from the signed-in device

The same setting turns this on. A web page can show a QR code that a phone scans to sign in.

1. The signed-in session calls `POST auth/device/offer` and shows the `code` as a QR code, with your server's address. With `LOKDOWN_DEVICE_APPROVAL_REQUIRE_VERIFICATION` this needs a fresh check first.
2. The new device sends the code to `auth/device/offer/accept` and gets a `device_secret`. The code works once, and gives no access.
3. The signed-in session checks `GET auth/device/offer/<id>`. Once it is `claimed`, show `device_name` and ask whether to allow it: `POST auth/device/offer/<id>/allow`, or `DELETE auth/device/offer/<id>` to refuse. Only the session that made the offer can do either.
4. The new device gets its tokens from `auth/device/status`, once.

Someone who photographs the code can use it first, so always show the name and let the person decide.

### Fresh check for security changes

On an account with two-factor, adding or removing a method returns `403` with `"code": "verification_required"` until the user confirms again. Send `totp_token`, `backup_code`, or a passkey response to `POST /api/auth/confirm`. For passkeys, get the challenge from `POST /api/auth/confirm/passkey` first. A check lasts five minutes and covers one change. A remembered device never counts. Django admin asks for an existing method on its own page before staff can add another.

### Upgrading from 1.x

- Run `python manage.py migrate`, switch to `LokdownJWTAuthentication`, and add `UserSessionMiddleware`.
- **Breaking:** clients must call `auth/confirm` before `auth/2fa/disable`, `auth/2fa/passkey/remove`, or adding a second method. `LOKDOWN_SECURITY_CHANGE_REQUIRES_2FA = False` restores the old behaviour.
- **Breaking:** password changes and two-factor resets now sign users out. `LOKDOWN_REVOKE_SESSIONS_ON_CREDENTIAL_CHANGE = False` turns that off.
- Minimum versions of Django, DRF, cryptography, and django-allauth are higher, to exclude releases with known vulnerabilities. Pillow is no longer installed; if your project uses it (for example for `ImageField`), add it to your own requirements.
- Existing JWTs keep working and appear in the session list after their next refresh. That refresh always returns a new refresh token, which clients should store.
- An old access token cannot be revoked individually before it expires. Revoking all other sessions does refuse it.

---

## User API keys

Optional **user-tied API keys** for machine-to-machine access to your own protected endpoints. Keys are hashed at rest (Django password hasher, same approach as backup codes). The full key is returned **once** at creation; only metadata is available afterward.

API keys are an **additional** auth mechanism — they do not replace password login, OAuth, or JWT token endpoints.

### Enable

```python
LOKDOWN_API_KEYS_ENABLED = True
LOKDOWN_API_KEY_MAX_LIFESPAN_DAYS = 365   # optional; None = no upper bound
LOKDOWN_API_KEY_ALLOW_INDEFINITE = True   # set False to require expires_in_days on create

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "lokdown.authentication.LokdownJWTAuthentication",
        "lokdown.authentication.LokdownApiKeyAuthentication",
    ],
}
```

### Manage keys (JWT required)

Create, list, and revoke keys while authenticated with a JWT from password login:

```bash
# Create (returns full key once)
curl -X POST http://localhost:8000/api/auth/api-keys \
  -H "Authorization: Bearer <jwt>" \
  -H "Content-Type: application/json" \
  -d '{"name": "CI deploy", "expires_in_days": 90}'

# List metadata only
curl http://localhost:8000/api/auth/api-keys \
  -H "Authorization: Bearer <jwt>"

# Revoke
curl -X DELETE http://localhost:8000/api/auth/api-keys/1 \
  -H "Authorization: Bearer <jwt>"
```

**Create response (201):**

```json
{
  "id": 1,
  "name": "CI deploy",
  "prefix": "lk_a1b2c3d4",
  "api_key": "lk_a1b2c3d4.<secret>",
  "created_at": "2026-06-06T12:00:00Z",
  "expires_at": "2026-09-04T12:00:00Z"
}
```

**List response (200):** metadata per key (`prefix`, `last_used_at`, `expires_at`, `is_active`) — no `api_key` field.

Omit `expires_in_days` to create an indefinite key when `LOKDOWN_API_KEY_ALLOW_INDEFINITE` is `True`.

### Use keys on your endpoints

After adding `LokdownApiKeyAuthentication` to `DEFAULT_AUTHENTICATION_CLASSES`, clients authenticate with:

```http
Authorization: Api-Key lk_a1b2c3d4.<secret>
```

The resolved user is available as `request.user` on any view protected by `IsAuthenticated`. API keys cannot be used to call lokdown login or key-management endpoints that require JWT.

See [docs/AUTHENTICATION.md — API keys](docs/AUTHENTICATION.md#api-workflow-user-api-keys) for full request/response shapes and lifespan rules.

---

## Social login (OAuth)

OAuth is **optional**. Enable only when you need Google/GitHub/etc. sign-in.

### Install and apps

```python
from lokdown.socialauth.settings_helper import (
    LOKDOWN_ALLAUTH_BASE_APPS,
    get_allauth_recommended_settings,
    get_lokdown_socialauth_middleware,
    get_provider_installed_apps,
)
from lokdown.socialauth.urls import get_allauth_urlpatterns

INSTALLED_APPS = [
    "lokdown",
    *LOKDOWN_ALLAUTH_BASE_APPS,
    *get_provider_installed_apps(["google", "github"]),
]

globals().update(get_allauth_recommended_settings())

SITE_ID = 1
LOKDOWN_SOCIALAUTH_ENABLED_PROVIDERS = ["google", "github"]
SOCIALACCOUNT_PROVIDERS = {"github": {}}

MIDDLEWARE = [
    # ...
    *get_lokdown_socialauth_middleware(),
]
```

```python
# urls.py
urlpatterns = [
    *get_allauth_urlpatterns(),
    path("api/", include("lokdown.urls")),
]
```

**Never set `VERIFIED_EMAIL: True` for GitHub.** Earlier versions of this page did. GitHub says for each address whether it is verified. That setting overrules it, so anyone who adds your address to their own GitHub account would be signed in as you. lokdown's adapter ignores it for GitHub since 2.0.1. If you used it, check the linked accounts under **Social accounts** in the admin.

### OAuth credentials (Django admin)

Client IDs and secrets are **not** read from environment variables.

1. Run migrations: `python manage.py migrate`
2. Open **Admin → Social applications**: `/admin/socialaccount/socialapp/`
3. Add a **Social application** per provider
4. Set **Client id** and **Secret key**
5. Under **Sites**, select the site matching `SITE_ID`

Register provider redirect URIs:

| Provider | Redirect URI |
|----------|----------------|
| Google | `https://your-domain/accounts/google/login/callback/` |
| GitHub | `https://your-domain/accounts/github/login/callback/` |

Providers appear in the API only after a linked Social application exists for the current Site.

### SPA-only frontend (recommended)

Your React/Vue/etc. app owns the login UI. With `HEADLESS_ONLY = True` (default via `get_allauth_recommended_settings()`), Django serves the headless API and provider OAuth callbacks only.

**Keep on Django:** `/_allauth/browser/v1/*`, `/accounts/<provider>/login/callback/`, `/api/auth/oauth/callback`

**Skip in your app:** allauth HTML login pages, `/accounts/login/` links

#### Same-origin via Vite proxy (recommended for local dev)

Proxy `/_allauth`, `/accounts`, and `/api` to Django so the OAuth `sessionid` cookie is set on the SPA host. Leave your API base **empty** and use relative URLs. Use **one hostname only** (`http://localhost:5173`, not both `localhost` and `127.0.0.1`).

```javascript
// vite.config.js
export default {
  server: {
    proxy: {
      "/api": "http://localhost:8000",
      "/accounts": "http://localhost:8000",
      "/_allauth": "http://localhost:8000",
    },
  },
};
```

Provider redirect URIs in Google/GitHub consoles use the **Django host**:

`http://localhost:8000/accounts/google/login/callback/`

**Flow:**

1. `GET /_allauth/browser/v1/config` — list providers
2. POST form to `/_allauth/browser/v1/auth/provider/redirect` (synchronous submit, not XHR)
3. After OAuth, allauth redirects to your SPA `callback_url`
4. `POST /api/auth/oauth/callback` with `credentials: "include"` and CSRF — session cookie auth, not Bearer JWT
5. Store JWTs (`requires_2fa` is always `false` after social login)

```javascript
// Discover providers
const { data } = await fetch("/_allauth/browser/v1/config").then((r) => r.json());
const providers = data.socialaccount.providers;

// Start OAuth — use a form POST (see docs/AUTHENTICATION.md for postForm helper)
// SPA callback route (/oauth/callback)
const csrfToken = document.cookie.match(/csrftoken=([^;]+)/)?.[1] ?? "";
const payload = await fetch("/api/auth/oauth/callback", {
  method: "POST",
  credentials: "include",
  headers: { "X-CSRFToken": csrfToken },
}).then((r) => r.json());
```

Restart Vite after changing `vite.config.js` proxy rules.

#### Cross-origin SPA (separate API host)

When the SPA and API run on different origins (e.g. `:5173` and `:8000`):

```python
SOCIALACCOUNT_LOGIN_ON_GET = True
CSRF_TRUSTED_ORIGINS = ["http://localhost:5173", "http://localhost:8000"]
CORS_ALLOWED_ORIGINS = ["http://localhost:5173"]
CORS_ALLOW_CREDENTIALS = True
```

Use absolute `next` URLs and `credentials: "include"`. POST requests need `X-CSRFToken`.

See [docs/AUTHENTICATION.md — SPA-only frontend](docs/AUTHENTICATION.md#spa-only-frontend-no-django-html-templates) and [OAuth workflow](docs/AUTHENTICATION.md#api-workflow-login-with-external-provider-oauth).

### OAuth API endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/api/auth/oauth/providers` | None | List providers + headless redirect metadata |
| GET | `/api/auth/oauth/{provider}/login` | None | Single provider headless redirect metadata |
| POST | `/api/auth/oauth/callback` | Django session + CSRF | Session → JWT (`requires_2fa: false`) |

---

## Local development (example project)

The `example/` directory is **not** published to PyPI. It runs django-lokdown from the repository for manual testing, including Google and GitHub OAuth.

### Setup

From the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cd example
python manage.py migrate
python manage.py runserver
```

Or: `./scripts/runserver.sh`

Default admin credentials after migrate: `admin` / `password`

### Dev URLs

| URL | Purpose |
|-----|---------|
| http://localhost:8000/ | Minimal dev home (Swagger link) |
| http://localhost:8000/api/schema/swagger-ui/ | OpenAPI / Swagger UI |
| http://localhost:8000/admin/ | Django admin |
| http://localhost:8000/auth/callback | Optional HTML/JSON OAuth bridge (dev only) |
| http://localhost:8000/oauth/callback | Alias of `/auth/callback` |

Use **one hostname** consistently (`localhost` or `127.0.0.1`) for OAuth, admin, and your SPA.

### Example project files

| File | Role |
|------|------|
| `example/devsite/settings.py` | allauth apps, middleware, CORS, CSRF |
| `example/devsite/socialauth_settings.py` | Supported providers and provider options |
| `example/devsite/auth_views.py` | Optional HTML/JSON `/auth/callback` (dev) |
| `example/devsite/urls.py` | `get_allauth_urlpatterns()` + `include(lokdown.urls)` |
| `example/api_schema.json` | Committed OpenAPI snapshot |

Regenerate schema:

```bash
cd example
python manage.py spectacular --file api_schema.json
```

### Contributing to the library

```bash
git clone https://github.com/your-username/django-lokdown.git
cd django-lokdown
pip install -e ".[dev]"
python manage.py migrate
python manage.py runserver
```

---

## Django admin

### Admin models

- **UserTimeBasedOneTimePasswords**: TOTP settings
- **PasskeyCredential**: WebAuthn credentials
- **BackupCodes**: Backup code management
- **LoginSession**: Active login sessions
- **FailedBackupCodeAttempt**: Failed backup code tracking
- **UserSession**, **RememberedDevice**: Signed-in sessions and remembered devices (admin can revoke)
- **DeviceApprovalRequest**, **SecurityEvent**: Device approval requests and their audit log
- **UserApiKey**: User-tied API key metadata (hashed secrets; admin can revoke)

Access at `/admin/`

### Admin 2FA (`ADMIN_2FA_REQUIRED = True`)

```python
from lokdown.urls import override_admin_urls

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/", include("lokdown.urls")),
]
urlpatterns = override_admin_urls(urlpatterns)
```

**First-time setup:** login → choose TOTP (→ backup codes) or Passkey → admin dashboard

**Subsequent login:** login → TOTP / passkey / backup code → admin dashboard

**Features:**

- One-click 2FA method selection (no confirmation buttons)
- Verification-before-save for TOTP
- Automatic passkey prompts
- Backup code display and download after TOTP setup (TXT/CSV)
- Dark mode support
- Security dashboard with adoption statistics

While `ADMIN_2FA_REQUIRED` is on, the admin opens only for sessions that passed the second factor on these pages, or that a social provider signed in. A staff session made in any other way, for example with allauth's own password login, is sent to the login page.

**Actions need the change permission.** Turning off two-factor, signing people out, revoking keys and replacing backup codes need `change` on the model, such as `lokdown.change_usertimebasedonetimepasswords`. Staff who may only view a list can no longer use them.

**Upgrading from 2.0.0:** signed-in staff sign in to the admin once more. Give staff who used these actions the change permission.

**Note:** If a user is already signed in via OAuth and then completes admin 2FA, lokdown clears the pending session key before switching users to avoid session flush errors.

---

## Models

### UserTimeBasedOneTimePasswords

- `user`, `totp_secret`, `pending_totp_secret`, `created_at`, `updated_at`, `last_used`

### PasskeyCredential

- `user`, `credential_id`, `public_key`, `sign_count`, `transports`, `rp_id`, `user_handle`, `created_at`, `last_used`

### BackupCodes

- `user`, `codes`, `created_at`, `updated_at`

### LoginSession

- `user`, `session_id`, `is_authenticated`, `requires_2fa`, `totp_verified`, `passkey_verified`, `challenge`, `expires_at`, `ip_address`, `user_agent`

### FailedBackupCodeAttempt

- `user`, `ip_address`, `user_agent`, `attempted_code`, `created_at`

### UserApiKey

- `user`, `name`, `prefix`, `key_hash`, `created_at`, `last_used_at`, `expires_at`, `revoked_at`

---

## Management commands

```bash
# Security audit (report only)
python manage.py security_audit --days 30 --export

# Preview cleanup (dry-run)
python manage.py security_audit --cleanup

# Apply cleanup
python manage.py security_audit --cleanup --force
```

---

## Customization

### Custom user model

```python
AUTH_USER_MODEL = "your_app.YourUserModel"
```

### Custom admin 2FA templates

Override in your project `templates/`:

- `2fa_setup.html`, `2fa_verify.html`, `2fa_setup_totp.html`, `2fa_setup_passkey.html`
- `templates/admin/security_dashboard.html`

---

## Security

1. **Rate limiting** — backup codes: 10 attempts/minute/IP; failed attempts logged
2. **Session management** — login sessions expire (default 10 minutes)
3. **Backup codes** — single-use, removed after verification
4. **Verification-before-save** — TOTP saved only after successful verification
5. **HTTPS** — required for WebAuthn in production
6. **JWT** — use `Authorization: Bearer` for API calls after login
7. **API keys** — hashed at rest; full key shown once at creation; optional expiry and revocation; disabled unless `LOKDOWN_API_KEYS_ENABLED = True`

### Session and backup code behavior

- Login sessions tied to IP and user agent
- 8 backup codes generated on TOTP setup (configurable)
- Passkey sign count prevents replay attacks

---

## System checks

Lokdown registers warnings when `DEBUG` is False (and for social auth when configured):

| ID | Topic |
|----|--------|
| `lokdown.W001` | `ADMIN_2FA_REQUIRED` not set |
| `lokdown.W002` | `WEBAUTHN_ORIGINS` not configured |
| `lokdown.W003` | `SITE_ID` missing (social auth) |
| `lokdown.W004` | `SOCIALACCOUNT_ADAPTER` not set to lokdown adapter |
| `lokdown.W005` | `ADMIN_2FA_REQUIRED` but no TOTP/passkey enrollment enabled |
| `lokdown.W006` | `ACCOUNT_ADAPTER` not set to lokdown adapter |
| `lokdown.W007` | SimpleJWT's authentication class used, so revoked sessions keep access until expiry |
| `lokdown.W008` | `signed_cookies` sessions, so browser sign-ins cannot be revoked |
| `lokdown.W009` | `UserSessionMiddleware` missing, so a browser can stay signed in after a password change |
| `lokdown.W010` | `VERIFIED_EMAIL: True` for a provider while people are signed in by email address |
| `lokdown.W011` | Saved devices are on, but `LOKDOWN_REMEMBER_DEVICE_DAYS` is `0`, so none can be saved |

```bash
python manage.py check
```

---

## Dependencies

- `django-ratelimit` — rate limiting
- `django-allauth[headless,socialaccount]` — bundled; enable in `INSTALLED_APPS` only for OAuth
- `pyotp` — TOTP
- `webauthn` — passkeys
- `qrcode[png]` — QR codes
- `djangorestframework`, `djangorestframework-simplejwt`, `drf-spectacular`, `django-cors-headers`

---

## License, contributing, and support

Install from PyPI as `django-lokdown` or from source with `pip install -e .`.

This project is licensed under the **GNU General Public License v3.0**. See the LICENSE file.

Contributions are welcome via Pull Request.

**Support:** loknuslabs@gmail.com — https://loknuslabs.io

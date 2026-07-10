import argparse
import base64
import json
import os
import secrets
from urllib.parse import quote, urlencode

import requests
from flask import Flask, jsonify, redirect, render_template, request, send_from_directory, session
from ldap3 import Connection, Server, Tls

app = Flask(__name__, template_folder="../templates", static_folder="../static", static_url_path="")
app.secret_key = os.getenv("SESSION_SECRET", "identity-demo-secret")


def get_demo_accounts():
    accounts = []
    email = os.getenv("DEMO_EMAIL", "admin@demo.com")
    password = os.getenv("DEMO_PASSWORD", "Demo123!")
    accounts.append({"email": email, "password": password})

    alt_email = os.getenv("DEMO_ALT_EMAIL")
    alt_password = os.getenv("DEMO_ALT_PASSWORD")
    if alt_email and alt_password:
        accounts.append({"email": alt_email, "password": alt_password})

    return accounts


def authenticate_demo(email, password):
    normalized_email = (email or "").strip().lower()
    normalized_password = password or ""

    if not normalized_email or not normalized_password:
        return {"success": False, "message": "Email dan password wajib diisi."}

    if "@" not in normalized_email:
        return {"success": False, "message": "Format email tidak valid."}

    for account in get_demo_accounts():
        if account["email"].lower() == normalized_email and account["password"] == normalized_password:
            return {"success": True, "message": f"Halo {normalized_email}. Login berhasil melalui backend demo."}

    return {"success": False, "message": "Email atau password salah. Coba akun demo yang tersedia."}


def get_session_config():
    return session.get("demo_config", {}) or {}


def get_sso_config():
    session_cfg = get_session_config().get("sso", {})
    return {
        "provider": session_cfg.get("provider") or os.getenv("SSO_PROVIDER", "microsoft"),
        "tenant_id": session_cfg.get("tenant_id") or os.getenv("SSO_TENANT_ID", ""),
        "client_id": session_cfg.get("client_id") or os.getenv("SSO_CLIENT_ID", ""),
        "client_secret": session_cfg.get("client_secret") or os.getenv("SSO_CLIENT_SECRET", ""),
        "redirect_uri": session_cfg.get("redirect_uri") or os.getenv("SSO_REDIRECT_URI", "http://127.0.0.1:3001/api/sso/callback"),
        "scope": session_cfg.get("scope") or os.getenv("SSO_SCOPE", "openid profile email"),
    }


def get_ldap_config():
    session_cfg = get_session_config().get("ldap", {})
    return {
        "server": session_cfg.get("server") or os.getenv("LDAP_SERVER", ""),
        "port": int(session_cfg.get("port") or os.getenv("LDAP_PORT", "389")),
        "use_ssl": (session_cfg.get("use_ssl") if session_cfg.get("use_ssl") is not None else os.getenv("LDAP_USE_SSL", "false").lower() == "true"),
        "base_dn": session_cfg.get("base_dn") or os.getenv("LDAP_BASE_DN", ""),
        "user_dn_template": session_cfg.get("user_dn_template") or os.getenv("LDAP_USER_DN_TEMPLATE", ""),
    }


def decode_jwt_payload(token):
    parts = token.split(".")
    if len(parts) < 2:
        return {}

    payload = parts[1]
    padding = "=" * (-len(payload) % 4)
    decoded = base64.urlsafe_b64decode(payload + padding).decode("utf-8")
    return json.loads(decoded)


@app.route("/")
@app.route("/index.html")
def root():
    return render_template("index.html")


@app.route("/config-page.html")
def config_page():
    return render_template("config-page.html")


@app.route("/integration-guide.html")
def integration_guide():
    return render_template("integration-guide.html")


@app.route("/success.html")
def success_page():
    return render_template("success.html")


@app.route("/styles.css")
def serve_styles():
    return send_from_directory(app.static_folder, "styles.css")


@app.route("/app.js")
def serve_app_js():
    return send_from_directory(app.static_folder, "app.js")


@app.route("/api/config", methods=["GET", "POST"])
def api_config():
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        session_config = get_session_config()
        if payload.get("tenant_id") is not None or payload.get("client_id") is not None or payload.get("client_secret") is not None or payload.get("redirect_uri") is not None or payload.get("scope") is not None:
            session_config["sso"] = {
                "tenant_id": payload.get("tenant_id", ""),
                "client_id": payload.get("client_id", ""),
                "client_secret": payload.get("client_secret", ""),
                "redirect_uri": payload.get("redirect_uri", ""),
                "scope": payload.get("scope", "openid profile email"),
            }
        if payload.get("ldap_server") is not None or payload.get("ldap_port") is not None or payload.get("ldap_base_dn") is not None or payload.get("ldap_user_dn_template") is not None or payload.get("ldap_use_ssl") is not None:
            session_config["ldap"] = {
                "server": payload.get("ldap_server", ""),
                "port": payload.get("ldap_port", "389"),
                "base_dn": payload.get("ldap_base_dn", ""),
                "user_dn_template": payload.get("ldap_user_dn_template", ""),
                "use_ssl": payload.get("ldap_use_ssl", False),
            }
        session["demo_config"] = session_config

    return jsonify({
        "sso": get_sso_config(),
        "ldap": get_ldap_config(),
        "demo_accounts": get_demo_accounts(),
    })


@app.route("/api/auth/password", methods=["POST"])
def auth_password():
    payload = request.get_json(silent=True) or {}
    result = authenticate_demo(payload.get("email", ""), payload.get("password", ""))
    return jsonify(result)


@app.route("/api/auth/ldap", methods=["POST"])
def auth_ldap():
    payload = request.get_json(silent=True) or {}
    domain = (payload.get("domain") or "").strip()
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""

    if not domain or not username or not password:
        return jsonify({"success": False, "message": "Domain, username, dan password wajib diisi."})

    ldap_cfg = get_ldap_config()
    if not ldap_cfg["server"]:
        return jsonify({
            "success": False,
            "message": "LDAP server belum dikonfigurasi. Set LDAP_SERVER di environment terlebih dahulu."
        })

    try:
        if "@" in username:
            bind_user = username
        else:
            bind_user = f"{username}@{domain}" if domain else username

        tls_config = Tls(validate=False) if ldap_cfg["use_ssl"] else None
        server = Server(ldap_cfg["server"], port=ldap_cfg["port"], use_ssl=ldap_cfg["use_ssl"], tls=tls_config)
        conn = Connection(server, user=bind_user, password=password, auto_bind=True)
        conn.unbind()

        return jsonify({
            "success": True,
            "message": f"Autentikasi LDAP berhasil untuk {bind_user}.",
            "user": bind_user,
        })
    except Exception as exc:
        return jsonify({"success": False, "message": f"LDAP authentication gagal: {exc}"})


@app.route("/api/sso/login")
def sso_login():
    cfg = get_sso_config()
    if not cfg["tenant_id"] or not cfg["client_id"]:
        return jsonify({
            "success": False,
            "message": "SSO belum dikonfigurasi. Set SSO_TENANT_ID dan SSO_CLIENT_ID terlebih dahulu."
        })

    state = secrets.token_urlsafe(16)
    session["sso_state"] = state
    params = {
        "client_id": cfg["client_id"],
        "response_type": "code",
        "redirect_uri": cfg["redirect_uri"],
        "scope": cfg["scope"],
        "state": state,
    }
    auth_url = f"https://login.microsoftonline.com/{cfg['tenant_id']}/oauth2/v2.0/authorize?{urlencode(params)}"
    return redirect(auth_url)


@app.route("/api/sso/callback")
def sso_callback():
    code = request.args.get("code")
    state = request.args.get("state")
    if not code:
        return jsonify({"success": False, "message": "Callback SSO tidak menerima code."})

    if state and session.get("sso_state") and state != session.get("sso_state"):
        return jsonify({"success": False, "message": "State SSO tidak valid."})

    cfg = get_sso_config()
    if not cfg["tenant_id"] or not cfg["client_id"]:
        return jsonify({"success": False, "message": "SSO belum dikonfigurasi."})

    if cfg["client_secret"]:
        token_url = f"https://login.microsoftonline.com/{cfg['tenant_id']}/oauth2/v2.0/token"
        token_payload = {
            "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "code": code,
            "redirect_uri": cfg["redirect_uri"],
            "grant_type": "authorization_code",
            "scope": cfg["scope"],
        }
        try:
            response = requests.post(token_url, data=token_payload, timeout=15)
            if response.ok:
                token_data = response.json()
                id_token = token_data.get("id_token", "")
                claims = decode_jwt_payload(id_token)
                email = claims.get("preferred_username") or claims.get("email") or "entra-user@demo.com"
                return redirect(f"/success.html?email={quote(email)}")
        except Exception as exc:
            return jsonify({"success": False, "message": f"Token exchange gagal: {exc}"})

    return redirect("/success.html?email=sso-user@demo.com")


@app.route("/<path:filename>")
def serve_static(filename):
    if filename.endswith(".html"):
        return render_template(filename)
    return send_from_directory(app.static_folder, filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3001)
    args = parser.parse_args()
    app.run(host="0.0.0.0", port=args.port, debug=True)

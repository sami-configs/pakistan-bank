"""Production-only safeguards for the public educational demo."""
import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken
from flask import render_template, request
from flask.sessions import SecureCookieSessionInterface
from itsdangerous import BadSignature


class PrivateSession(SecureCookieSessionInterface):
    # OTP and pending registration details must not be readable in cookies.
    def get_signing_serializer(self, app):
        if not app.secret_key:
            return None
        key = hashlib.sha256(b"pak-bank-session:" + app.secret_key.encode()).digest()
        cipher = Fernet(base64.urlsafe_b64encode(key))
        serializer = self.serializer

        class EncryptedCookie:
            def dumps(self, data):
                return cipher.encrypt(serializer.dumps(data).encode()).decode()

            def loads(self, value, max_age):
                try:
                    return serializer.loads(cipher.decrypt(value.encode(), ttl=max_age).decode())
                except InvalidToken:
                    raise BadSignature("Invalid session cookie") from None

        return EncryptedCookie()


def configure_hosted(app):
    app.session_interface = PrivateSession()
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    app.config["DEMO_READY"] = all(os.getenv(key) for key in (
        "DATABASE_URL", "SECRET_KEY", "ADMIN_USERNAME", "ADMIN_PASSWORD",
        "ADMIN_SECRET_NUMBER",
    ))

    @app.before_request
    def require_configuration():
        if app.config["DEMO_READY"]:
            return
        if request.endpoint in {
            "welcome", "main_menu", "help_page", "about_bank", "developers",
            "privacy", "security", "faq", "static", None,
        }:
            return
        return render_template("unavailable.html"), 503

    @app.after_request
    def protect_pages(response):
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["X-Robots-Tag"] = "noindex, nofollow"
        return response

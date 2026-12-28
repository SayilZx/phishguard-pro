"""Helpers for the tests of the admin site."""

import re

from tests.conftest import run_sql

ADMIN_PASSWORD = "copper lantern beside river"
HOST = "http://127.0.0.1:5002"
REASON = "Asked for by phone"


def csrf_in(html):
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


class AdminUser:
    """An admin and a browser of theirs."""

    def __init__(self, app, admin_id, name, password, secret, recovery_codes, ip="198.51.100.200"):
        self.app, self.id, self.name, self.password = app, admin_id, name, password
        self.secret, self.recovery_codes = secret, recovery_codes
        self.ip = {"REMOTE_ADDR": ip}
        self.client = app.test_client()

    @property
    def host(self):
        return f"http://127.0.0.1:{self.app.config['ADMIN_PORT']}"

    def other_browser(self, ip="198.51.100.201"):
        return AdminUser(self.app, self.id, self.name, self.password, self.secret, self.recovery_codes, ip)

    def code(self):
        """A code that works now, also if the one of this half minute was used already."""
        from admin import codes

        run_sql("UPDATE admin_authenticators SET last_step = 0 WHERE admin_id = :id", id=self.id)
        return codes.code_at(self.secret, codes.step_now())

    def wrong_code(self):
        from admin import codes

        now = codes.step_now()
        right = {codes.code_at(self.secret, step) for step in range(now - 3, now + 4)}
        return next(code for code in ("000000", "111111", "222222", "333333", "444444", "555555", "666666", "777777")
                    if code not in right)

    def get(self, path, **options):
        return self.client.get(path, base_url=self.host, environ_base=self.ip, **options)

    def raw_post(self, path, fields, **options):
        return self.client.post(path, base_url=self.host, environ_base=self.ip, data=fields, **options)

    @property
    def csrf(self):
        """The token that every page of this session holds."""
        return csrf_in(self.get("/users").text)

    def post(self, path, **fields):
        return self.raw_post(path, {"csrf_token": self.csrf, **fields})

    def sign_in(self, code=None, **fields):
        token = csrf_in(self.get("/sign-in").text)
        return self.raw_post("/sign-in", {"csrf_token": token, "name": self.name, "password": self.password,
                                          "code": self.code() if code is None else code, **fields})

    def signed_in(self):
        answer = self.sign_in()
        assert (answer.status_code, answer.headers["Location"]) == (303, "/"), answer.text
        return self

    @property
    def is_signed_in(self):
        return self.get("/").status_code == 200

    @property
    def session_id(self):
        cookie = self.client.get_cookie("tabbas_admin_session", domain="127.0.0.1")
        return cookie.value if cookie else None

    @property
    def cookies(self):
        return {"tabbas_admin_session": self.session_id}

    def open(self, email="ada@example.com", reason=REASON):
        answer = self.post("/users", email=email, reason=reason)
        assert answer.headers.get("Location") == "/account", answer.text
        return self


def make_admin(app, name="ada", password=ADMIN_PASSWORD, ip="198.51.100.200", is_active=True):
    """Without the script and without a log entry."""
    from admin import codes
    from admin.models import Admin, AdminAuthenticator, AdminRecoveryCode
    from backend.accounts.passwords import hash_password
    from backend.community_db.db_connector import get_db

    secret, recovery_codes = codes.new_secret(), codes.new_recovery_codes()
    with get_db() as session:
        admin = Admin(name=name, password_hash=hash_password(password), is_active=is_active)
        session.add(admin)
        session.flush()
        session.add(AdminAuthenticator(admin_id=admin.id, secret_encrypted=codes.encrypt(secret, admin.id)))
        session.add_all(AdminRecoveryCode(admin_id=admin.id, code_hash=codes.recovery_hash(admin.id, code))
                        for code in recovery_codes)
        return AdminUser(app, admin.id, name, password, secret, recovery_codes, ip)


def entries(action=None):
    """The action log, oldest first."""
    rows = run_sql("SELECT * FROM admin_log ORDER BY id")
    return [row for row in rows if action in (None, row["action"])]

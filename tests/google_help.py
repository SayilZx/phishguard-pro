"""Helpers for the tests of the Google check.  Nothing here reaches Google: see FakeGoogle."""

import json
import threading
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.conftest import Account, run_sql

KEY = "invented-key-for-tests-only-000000000000"
CHECK = "google_check"


def in_time(**delta):
    return (datetime.now(timezone.utc) + timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def match_body(*kinds, **delta):
    return json.dumps({"threat": {"threatTypes": list(kinds or ("SOCIAL_ENGINEERING",)),
                                  "expireTime": in_time(**(delta or {"hours": 1}))}})


class FakeGoogle:
    """A server on this computer that stands where Google would be.  .asked has every request."""

    def __init__(self):
        self.asked, self.status, self.body, self.wait = [], 200, "{}", 0.0
        self.by_address = {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                from time import sleep
                from urllib.parse import parse_qs, urlsplit

                parts = urlsplit(self.path)
                query = parse_qs(parts.query)
                fake.asked.append({"path": parts.path, "query": query, "headers": dict(self.headers), "line": self.path})
                sleep(fake.wait)
                body = fake.by_address.get(query.get("uri", [""])[0], fake.body).encode()
                try:
                    self.send_response(fake.status)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, *arguments):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def addresses(self):
        return [asked["query"]["uri"][0] for asked in self.asked]

    def connect(self, seconds):
        return HTTPConnection("127.0.0.1", self.server.server_port, timeout=seconds)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake_google():
    fake = FakeGoogle()
    yield fake
    fake.close()


def check_of(application):
    from backend.known_lists import check

    return check.of(application)


def choose(account, choice):
    run_sql("UPDATE users SET google_check = :choice WHERE id = :id", choice=choice, id=account.id)


@pytest.fixture
def google_app(make_app, fake_google, lookups, monkeypatch):
    """
    google_app() is an app with the real client that talks to FakeGoogle.  google_app("stand-in")
    has the stand-in.  Every site has a public address, unless a test says otherwise.
    """
    from backend.known_lists import google

    made = []
    lookups.records["A"] = ["8.8.8.8"]

    def build(mode="on", **environment):
        monkeypatch.setattr(google.Google.__init__, "__defaults__", (fake_google.connect,))
        application = make_app(GOOGLE_WEB_RISK=mode, GOOGLE_WEB_RISK_KEY=KEY if mode == "on" else "",
                               **{"GOOGLE_WEB_RISK_SHOW_NO_MATCH": "", "GOOGLE_WEB_RISK_ACCOUNT_LIMIT": ""} | environment)
        made.append(application)
        return application

    yield build
    for application in made:
        if check_of(application):
            check_of(application).wait_until_idle()


@pytest.fixture
def person(new_account):
    """person(app), or person(app, "ben@example.com", choice=None): signed in to that app."""

    def create(application, email="ada@example.com", choice=True):
        account = new_account(email)
        client = application.test_client()
        for name, value in account.cookies.items():
            client.set_cookie(name, value)
        found = Account(client, email, account.password, account.id)
        choose(found, choice)
        return found

    return create


def google_of(response):
    return response.get_json()["known_lists"]["google"]


def counts():
    return {row["kind"]: row["count"] for row in run_sql("SELECT kind, count FROM known_list_counts")}


def used(table="known_list_usage"):
    return sum(row["used"] for row in run_sql(f"SELECT used FROM {table}"))

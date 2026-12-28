"""Helpers for the account tests: a visitor who fills in forms as a browser would."""

from tests.conftest import GOOD_PASSWORD, code_in, csrf_of, mails_to, run_sql

ADA, BEN = "ada@example.com", "ben@example.com"
OTHER_PASSWORD = "seven quiet green lamps"


class Visitor:
    def __init__(self, app, ip="198.51.100.1"):
        self.client = app.test_client()
        self.ip = {"REMOTE_ADDR": ip}

    def get(self, path, **options):
        return self.client.get(path, environ_base=self.ip, **options)

    def token(self, path):
        return csrf_of(self.get(path).get_data(as_text=True))

    def send(self, path, page=None, **fields):
        """Open the page, take its token and send its form."""
        return self.client.post(path, environ_base=self.ip,
                                data={"csrf_token": self.token(page or path), **fields})

    def sign_up(self, email=ADA, password=GOOD_PASSWORD):
        return self.send("/sign-up", email=email, password=password)

    def confirm(self, code, password=GOOD_PASSWORD):
        return self.send("/confirm-email", code=code, password=password)

    def forgot(self, email=ADA):
        return self.send("/forgot-password", email=email)

    def reset(self, code, password=OTHER_PASSWORD):
        return self.send("/reset-password", code=code, password=password)

    def sign_in(self, email=ADA, password=GOOD_PASSWORD, **fields):
        return self.send("/sign-in", email=email, password=password, **fields)

    @property
    def is_signed_in(self):
        return self.client.get("/api/v1/history").status_code == 200


def last_code(address=ADA, subject="Confirm"):
    return code_in([mail for mail in mails_to(address) if subject in mail["Subject"]][-1])


def subjects(address=ADA):
    return [mail["Subject"] for mail in mails_to(address)]


def user_row(email=ADA):
    rows = run_sql("SELECT * FROM users WHERE email = :email", email=email)
    return rows[0] if rows else None


def same_page(response, *addresses):
    """The page without what differs for each visitor."""
    text = response.get_data(as_text=True)
    for address in addresses:
        text = text.replace(address, "ADDRESS")
    return response.status_code, text

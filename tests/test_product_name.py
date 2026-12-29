"""The product name comes from config/product.py, and the old name is gone from what users see."""

import os
import re
import subprocess
import sys

from config.product import PRODUCT_NAME
from tests.conftest import PROJECT_ROOT
from tests.test_pages import PAGES, visible_text

MEANING = 'Tabbas is Hausa for "certainly".'
ADDRESS = "https://github.com/SayilZx/phishguard-pro"

# Runs the app under another name and prints everything that should follow it
OTHER_NAME = """
import logging, sys
log = logging.getLogger('phishguard')          # keeps logs/app.log untouched
log.addHandler(logging.StreamHandler(sys.stdout)); log.setLevel(logging.INFO)
import config.product
config.product.PRODUCT_NAME = 'Zebrafish'
from backend.app import create_app
from backend.message_checks.job_requests import WARNING
client = create_app().test_client()
print(WARNING)
print(client.get('/api/v1/history').headers['WWW-Authenticate'])
for page in sys.argv[1:]:
    print(client.get(page, follow_redirects=True).get_data(as_text=True))
for _ in range(60):
    last = client.get('/privacy')
print(last.status_code, last.get_data(as_text=True))
"""


def read(name):
    return (PROJECT_ROOT / name).read_text(encoding="utf-8")


def test_one_constant_changes_the_name_everywhere(app):
    result = subprocess.run([sys.executable, "-c", OTHER_NAME, *PAGES, "/missing"], cwd=PROJECT_ROOT, text=True,
                            env=dict(os.environ), capture_output=True, timeout=60)
    assert result.returncode == 0, result.stderr
    shown = result.stdout
    for part in ("Zebrafish started — env=", "Zebrafish does not scan the code or files.", 'Bearer realm="Zebrafish"',
                 "<title>Zebrafish: see where", "<title>Too many page loads | Zebrafish</title>"):
        assert part in shown, part
    assert shown.count('<meta name="application-name" content="Zebrafish">') == len(PAGES) + 1
    assert shown.count("</span>Zebrafish</a>") == len(PAGES) + 1
    assert shown.count(MEANING) == 2                 # the front page and About
    assert "Tabbas" not in shown.replace(MEANING, "")


def test_templates_and_scripts_do_not_repeat_the_name():
    assert PRODUCT_NAME not in visible_text().replace(MEANING, "")


def test_pages_do_not_show_the_old_name(client):
    for page in [*PAGES, "/missing", "/api/v1/health", "/api/v1/history"]:
        response = client.get(page)
        shown = f"{response.headers}{response.get_data(as_text=True)}".replace(ADDRESS, "")
        assert not re.search("phishguard", shown, re.I), page


def test_documents_use_the_new_name():
    readme, summary = read("README.md"), read("docs/technical_summary.md")
    assert readme.startswith(f"# {PRODUCT_NAME}\n")
    assert summary.startswith(f"# {PRODUCT_NAME} ")
    assert readme.count("The project was formerly called PhishGuard Pro.") == 1
    assert readme.count("PhishGuard") == 1 and "PhishGuard" not in summary

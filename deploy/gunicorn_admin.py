"""
gunicorn for the admin site, started from the project folder:

    gunicorn -c deploy/gunicorn_admin.py admin.wsgi:app

TABBAS_SOCKET and TABBAS_THREADS come from the environment of the service.  Unlike the settings
of the app they are not read from .env.  Everything else is in config/web_server.py.
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.web_server import *  # noqa: E402,F401,F403

bind = os.environ.get("TABBAS_SOCKET", "").strip() or "unix:/run/tabbas-admin/admin.sock"
threads = int(os.environ.get("TABBAS_THREADS", "").strip() or "2")

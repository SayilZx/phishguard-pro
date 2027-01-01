"""
The public app for a WSGI server, see deploy/gunicorn_web.py.  For development there is
python backend/app.py.
"""

from config.private_log import set_up

set_up()        # before the libraries are imported

from backend.app import create_app  # noqa: E402
from backend.known_lists.check import start_upkeep  # noqa: E402

app = create_app()
start_upkeep(app)

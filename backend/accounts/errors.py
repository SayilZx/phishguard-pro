"""Errors that end a request."""


class Unavailable(Exception):
    """The app cannot do this safely right now.  Answered with 503."""

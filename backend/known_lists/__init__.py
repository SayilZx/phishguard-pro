"""
backend/known_lists
===================
Lists of somebody else: is a link on them?  There are two, and a mistake in one never reaches the
other.  cert/ has the CERT Polska Warning List, as a copy on our own server.  The files here are for
Google Web Risk, which is asked about one link at a time:

    address.py    what may leave Tabbas of a link, and what may not.  Text only.
    public.py     is the site on the public internet?
    switch.py     the settings, read on their own.  A wrong one turns the check off and nothing else.
    keeper.py     counts and limits the calls, and makes them.  Later a service of its own.
    google.py     the call to Google
    stand_in.py   answers for invented links, for development and tests
    tables.py     hashes, counts and the matches that are still in date
    upkeep.py     deletes what has run out
    check.py      what the rest of the app uses
    wording.py    what the pages and the API say

Nothing in here may stop a normal check.  docs/known_lists.md has the whole design.
"""

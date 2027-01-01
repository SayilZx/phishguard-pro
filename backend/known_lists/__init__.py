"""
backend/known_lists
===================
Asks a list of somebody else whether a link is on it.  So far there is one: Google Web Risk.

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

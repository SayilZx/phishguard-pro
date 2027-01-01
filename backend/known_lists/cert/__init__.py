"""
backend/known_lists/cert
========================
The CERT Polska Warning List, as a copy on our own server.  Nobody is asked about a link: a
downloader writes a file, and the public site only reads it.

    list_file.py   checks a list and replaces the file.  Standard library only.
    fetch.py       downloads the list.  Standard library only, and locked until stage 4.
    switch.py      the settings, read on their own
    held_back.py   entries that would hit everybody on a shared service or a company
    links.py       the names of the sites that a link or a message can lead to
    reader.py      the copy in memory
    wording.py     what the pages and the API say
    check.py       what the rest of the app uses

list_file.py and fetch.py must run without the settings, the keys and the database of the app, so
they import nothing of it.  docs/known_lists.md has the whole design.
"""

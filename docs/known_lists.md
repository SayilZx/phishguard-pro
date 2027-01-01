# Lists of others

Tabbas can look for a link on two lists of others: Google Web Risk (sections 1 to 11) and the CERT Polska
Warning List (sections 12 to 22). Both are off. This is the approved design of both, and what of it is
built. It is written so that later stages need no other notes. The approved texts are in [wording.md](wording.md).

| Stage | What | State |
|---|---|---|
| 2 | Everything inside the public site, with invented answers from a stand-in | Built, off by default |
| 3 | The CERT Polska Warning List as a copy on our own server, with invented entries | Built, off by default |
| 4 | A small service of its own that alone holds the key and talks to Google, and the job that downloads the CERT list | Not built, needs its own decision |

# The check against Google's list

**No link has ever been sent to Google by this project.** The client for Google is written and was
tested only against a server on the same computer.

## 1. Settings

They are read by `backend/known_lists/switch.py` from the environment of the public site.

| Name | Values | Standard |
|---|---|---|
| `GOOGLE_WEB_RISK` | `off`, `stand-in`, `on` | `off` |
| `GOOGLE_WEB_RISK_KEY` | the key, needed for `on` | empty |
| `GOOGLE_WEB_RISK_MONTHLY_LIMIT` | 100 to 45000 calls for the whole site | 40000 |
| `GOOGLE_WEB_RISK_ACCOUNT_LIMIT` | 1 to 1000 calls for one account | 300 |
| `GOOGLE_WEB_RISK_SHOW_NO_MATCH` | `off`, `on` | `off` |

- **Production refuses `on`** until stage 4 is built (`HAS_SERVICE` in `switch.py`), and always
  refuses `stand-in`. Normal checks go on, and the admin site says what is wrong.
- A mistake in any of these lines turns this check off and nothing else. It never stops the app.
- While it is off there is no field in the API, no address to save a choice, and nothing on the
  public pages. The admin overview has one line, "Google check: off".
- `GOOGLE_WEB_RISK_SHOW_NO_MATCH` stays off until Google has answered question 1 below.

## 2. When Google is asked

All of these have to be true:

1. The check is in use.
2. Somebody is signed in on the website. Requests with a token never lead to a call and never get
   an answer of Google, also in `/history`.
3. This person chose "Add Google's list". An empty `users.google_check` means that they were not asked
   yet, and then nothing is sent. They are asked once, before their first check of a link, with two
   buttons of the same kind. They can change it beside the form.
4. They entered the link themselves. Links inside a message are never sent.
5. The link may be sent, see section 3.
6. Neither the limit of the account nor that of the site is reached.

If a choice can't be saved, the link is checked without Google and the page says so. The page then
sends the header `X-Google-Check: no`, which can only keep Google out and never let it in.

## 3. What leaves Tabbas

Of a link we send http or https, the name of the site, and the first parts of the path, as long as
each part is made only of ordinary words from `path_words.json`, such as `login` or
`reset-password`. The first part that is anything else ends it. If nobody can tell whether a part
is private, it is left out. Never sent: user name, password, port, everything after a ? or #, short
links, private, internal and reserved addresses, names with a long code in front, and the bare name
of a shared service.

Before anything is sent, the full name is looked up. Every address has to be public. No answer, no
address or one private address means that nothing is sent.

**Links that programs read differently.** Browsers take `\` for `/`, and other programs don't. So
`https://evil.example\@paypal.com/login` opens evil.example in a browser, and paypal.com in some
other programs. Both places are checked, the browser's first, with two calls at most. Each one is
judged on its own. If one isn't sent, the reason is counted for the admin site.

The name of a site can itself be private, such as the name of a person or company. It can't be
left out, because then there is nothing to check. The notice on the page says so.

All links are invented. `tests/google_links.json` has the same list, and the tests check it.

| # | Link | Sent first | Sent second |
|---|---|---|---|
| 1 | `https://shop.example/login` | `https://shop.example/login` |  |
| 2 | `https://Shop.Example:8443/Login?next=/account#top` | `https://shop.example/Login` |  |
| 3 | `https://ada:geheim@shop.example/account/` | `https://shop.example/account/` |  |
| 4 | `https://shop.example/reset-password/9f3kQ7vT2mXw8LpZ` | `https://shop.example/reset-password/` |  |
| 5 | `https://shop.example/reset-password?token=9f3kQ7vT2mXw8LpZ` | `https://shop.example/reset-password` |  |
| 6 | `https://team.example/invite/ada-schmidt-x82k` | `https://team.example/invite/` |  |
| 7 | `https://team.example/join/BLUE-HORSE-7` | `https://team.example/join/` |  |
| 8 | `https://shop.example/orders/100482/invoice.html` | `https://shop.example/orders/` |  |
| 9 | `https://shop.example/users/ada.schmidt@mail.example/settings` | `https://shop.example/users/` |  |
| 10 | `https://shop.example/unsubscribe/ada.schmidt%40mail.example` | `https://shop.example/` |  |
| 11 | `https://shop.example/users/ada-schmidt/photos` | `https://shop.example/users/` |  |
| 12 | `https://shop.example/call/+44-7700-900123` | `https://shop.example/` |  |
| 13 | `https://shop.example/track/447700900123` | `https://shop.example/track/` |  |
| 14 | `https://docs.google.com/document/d/1AbCinventedXyZ/edit` | Not sent: only the name of a shared service would be left |  |
| 15 | `https://acme-invented.sharepoint.com/:w:/s/hr/EaBcInvented` | `https://acme-invented.sharepoint.com/` |  |
| 16 | `https://www.dropbox.com/scl/fi/inv3nted/salaries.pdf?rlkey=abc` | Not sent: only the name of a shared service would be left |  |
| 17 | `https://bit.ly/3InvEnt` | Not sent: short link, its code may be private |  |
| 18 | `https://shop.example/%6C%6F%67%69%6E` | `https://shop.example/login` |  |
| 19 | `https://shop.example/%256C%256Fgin/verify` | `https://shop.example/login/verify` |  |
| 20 | `https://shop.example/a/../login//verify/` | `https://shop.example/login/verify/` |  |
| 21 | `https://shop.example/login%3Femail%3Dada@mail.example` | `https://shop.example/` |  |
| 22 | `https://münchen-shop.example/anmelden` | `https://xn--mnchen-shop-thb.example/` |  |
| 23 | `https://shop.example/hilfe/überweisung` | `https://shop.example/` |  |
| 24 | `https://раураӏ.example/login` | `https://xn--80aa0cbo65f.example/login` |  |
| 25 | `https://paypal.com@evil.example/login` | `https://evil.example/login` |  |
| 26 | `https://paypal.com%40evil.example/login` | `https://evil.example/login` |  |
| 27 | `https://paypal.com\@evil.example/login` | `https://paypal.com/` | `https://evil.example/login` |
| 28 | `https://9f3kq7vt2mxw8lpzab.files.example/view` | Not sent: the name itself holds a long code |  |
| 29 | `http://intranet/login` | Not sent: private, internal or reserved address |  |
| 30 | `https://payroll.corp/login` | Not sent: private, internal or reserved address |  |
| 31 | `https://printer.local/status` | Not sent: private, internal or reserved address |  |
| 32 | `http://192.168.1.20/admin` | Not sent: private, internal or reserved address |  |
| 33 | `http://3232235796/admin` | Not sent: private, internal or reserved address |  |
| 34 | `http://203.0.113.7/login` | Not sent: private, internal or reserved address |  |
| 35 | `http://8.8.4.4/login/x7Kq2` | `http://8.8.4.4/login/` |  |
| 36 | `http://[2001:db8::5]/login` | Not sent: private, internal or reserved address |  |
| 37 | `http://[::ffff:192.168.1.20]/admin` | Not sent: private, internal or reserved address |  |
| 38 | `http://[64:ff9b::c0a8:114]/admin` | Not sent: private, internal or reserved address |  |
| 39 | `http://[2606:4700:4700::1111]/verify/ada` | `http://[2606:4700:4700::1111]/verify/` |  |
| 40 | `ada.schmidt@mail.example` | Not sent: not a web link |  |
| 41 | `tel:+447700900123` | Not sent: not a web link |  |
| 42 | `https://shop.example/redirect?url=https://evil.example/login` | `https://shop.example/` |  |
| 43 | `https://sites.google.com/view/ada-shop` | Not sent: only the name of a shared service would be left |  |
| 44 | `https://ada-shop.netlify.app/login` | `https://ada-shop.netlify.app/login` |  |
| 45 | `https://shop.example/wp-content/plugins/x9z/login.php` | `https://shop.example/wp-content/plugins/` |  |
| 46 | `https://shop.example/session;jsessionid=8F3A/login` | `https://shop.example/` |  |
| 47 | `https://evil.example\@paypal.com/login` | `https://evil.example/` | `https://paypal.com/login` |
| 48 | `https://evil.example\@shop.example/verify?x=1` | `https://evil.example/` | `https://shop.example/verify` |
| 49 | `https://shop.example/a\@evil.example/login` | `https://shop.example/` |  |
| 50 | `https://evil.example/login\@paypal.com/verify` | `https://evil.example/login/` |  |
| 51 | `https://evil.example:443\@paypal.com:8443/login/x7Kq2` | `https://evil.example/` | `https://paypal.com/login/` |
| 52 | `https://ada:geheim@evil.example\@paypal.com/login` | `https://evil.example/` | `https://paypal.com/login` |
| 53 | `https:\\evil.example\@paypal.com\login` | `https://evil.example/` | `https://paypal.com/login` |
| 54 | `https://bit.ly\@evil.example/login` | Not sent: short link, its code may be private | `https://evil.example/login` |
| 55 | `https://evil.example\@bit.ly/3InvEnt` | `https://evil.example/` | Not sent: short link, its code may be private |
| 56 | `https://evil.example\@192.168.1.20/admin` | `https://evil.example/` | Not sent: private, internal or reserved address |
| 57 | `http://192.168.1.20\@evil.example/login` | Not sent: private, internal or reserved address | `http://evil.example/login` |
| 58 | `https://evil.example\@docs.google.com/document/d/1AbC/edit` | `https://evil.example/` | `https://docs.google.com/document/` |
| 59 | `https://evil.example\\@paypal.com/login` | `https://evil.example/` | `https://paypal.com/login` |
| 60 | `https://evil.example\%40paypal.com/login` | `https://evil.example/` | `https://paypal.com/login` |
| 61 | `evil.example\@paypal.com/login` | `http://evil.example/` | `http://paypal.com/login` |
| 62 | `https://evil.example\@paypal.com\@other.example/login` | `https://evil.example/` | `https://other.example/login` |
| 63 | `https://shop.example:443@evil.example/login` | `https://evil.example/login` |  |
| 64 | `ftp://shop.example/login` | Not sent: not a web link |  |
| 65 | `https://ada-schmidt.blog.example/about` | `https://ada-schmidt.blog.example/about` |  |

## 4. Counting and limits

- Each call is counted before it is made, in one short transaction that is saved first: once for
  the account, once for the site. If either limit is reached, neither is counted and no call is made.
  If counting fails, no call is made.
- If the app stops halfway, the call stays counted. We may count too many, never too few.
- A month begins on the 1st at midnight UTC.
- After 5 failures in a row there is a pause of 1 minute, and after a refused key one of 15.
- Google gets 2 seconds at most, inside the 4 seconds that the other lookups have.
- A check never waits for or fails because of any of this.
- Two of our months can overlap one month of Google, and a backup that is brought back can turn the
  count back. So the limit is well below the 100,000 free calls.

## 5. What is kept, and for how long

| What | Where | How long |
|---|---|---|
| The choice of a person | `users.google_check` | As long as the account |
| A match: scrambled address, kind, end | `known_list_matches` | Until Google's answer ends, then about a minute. Not in backups |
| Calls of an account this month, under a scrambled number | `known_list_account_usage` | Until the month ends (UTC), then about a minute |
| Calls of the whole site by month | `known_list_usage` | Kept. It says nothing about a person |
| Failures and links that were not sent, by day and kind | `known_list_counts` | Kept. It says nothing about a person or link |
| State for the admin site | `known_list_state` | One row |

That an address is *not* on the list is never saved. "Scrambled" means a hash with the secret key
of the site, with a purpose of its own for each use, so the tables can't be compared with each other.

**When an account is deleted or changes its address.** The other limits remember a given-up address
for 2 days, because they end within a day. This count lasts a month. While that entry of 2 days
exists, the timer copies the count to a row under a scrambled form of the address, and deletes the
row of the account once no account uses it. Whoever signs up with the address again goes on from that
number. So one number under one scrambled address stays until the month ends. Backups can hold it
for as long as they hold other deleted data.

The timer (`upkeep.py`) runs once a minute in the process that serves the site, also while the check
is off. Off means that the matches and the counts of accounts are deleted at once.

## 6. Results

A match shows High risk. Our own score, and what is saved, don't change. The page shows the warning
with "Advisory provided by Google" and a link to learn more, until Google's answer ends. Then the
warning goes, also from a page that is still open, and our own result comes back. A review by an admin
never hides a match.

The title and the main sentence are in `guidance`, with the code `ON_A_LIST`, see `on_a_list.py`. They begin with our
own check. If only Google lists the address, they say "it may be dangerous". `after_expiry` has the `verdict`, the
`guidance` and the `text` for the time after Google's answer: the words for the CERT list if that has the link too, else
those of our own result.

`known_lists.google.state` in the API:

| State | Meaning |
|---|---|
| `match` | On the list, with `title`, `text`, `kinds`, `links`, `expires_at`, `expires_in` and `after_expiry` |
| `nothing_to_show` | "There is no Google warning to show. That doesn't mean the link is safe." |
| `slow`, `failed` | No answer. That says nothing about the link |
| `not_checked` | `reason`: `token`, `not-chosen`, `declined`, `not-this-time` or `no-link` |
| `not_saved` | Only in `/history`: no match is in date. Whether there ever was one isn't known |

`nothing_to_show` is one answer for three cases: Google found nothing, the link may not be sent, and
a limit is reached. So nobody can tell from it whether Google was asked and found nothing. Once
Google allows it, `GOOGLE_WEB_RISK_SHOW_NO_MATCH=on` splits it into `no_match`, `over_limit` and
`not_checked` with the reason.

## 7. The stand-in

`GOOGLE_WEB_RISK=stand-in` sends nothing. The name of an invented site decides the answer, such as
`deceptive.example`, `malware.example`, `unwanted.example`, `short.example` (ends after 20 seconds),
`slow.example` and `broken.example`. Whatever it says carries "Test result, not from Google" on the
page, in the lists and in the API, and never the line "Advisory provided by Google". Its matches and
counts are stored under another name, `google-test`, so they can never appear as Google's.

## 8. Who may read what

- The public site reads and writes the five tables and the choice. Stage 4 takes the counting and the
  key away from it.
- The admin site reads totals, kinds of failure and the state. It has no right on the matches or the
  counts of accounts. It never gets the key: not even whether a part of it is right.
- The logs never hold an address that was sent, a scrambled value or the key. The line that each scan
  has always had still names the site, as the privacy page says.

## 9. Google's terms, as read on 1 January 2027

- Section 48 of the [service terms](https://cloud.google.com/terms/service-terms) and the
  [rules for warnings](https://docs.cloud.google.com/web-risk/docs/user-warnings) allow a warning that is
  in date, in careful words, with the credit, a link to learn more and a notice that the list has mistakes.
- The [page about caching](https://docs.cloud.google.com/web-risk/docs/caching) allows keeping a match
  until it ends.
- Not clear, so not done or behind a switch: telling people "no match", and answers through our API.

Questions for Google that are still open:

1. May we show the person who entered the link that Web Risk returned no match, with a notice that
   this doesn't mean the link is safe?
2. May we return a match or no match to that same person through our own API, using their personal
   token? Or does this count as redistribution?
3. May we store a match as a keyed hash (HMAC) of the address, with the threat type and expireTime,
   delete it at expireTime, and until then use it to answer other signed-in users who enter the same
   address?
4. Do failed `uris.search` calls count towards the 100,000 free calls, and in which time zone does the
   billing month begin?
5. How long does Google keep addresses sent to `uris.search`, and for what purposes?

## 10. Before real use (stage 4)

1. Answers of Google to the questions above.
2. The service of its own. `keeper.py`, `google.py` and their tables move there. What goes in and out of
   `Keeper.ask()` is plain data already, and it never gets the full link, an email address or the number
   of an account.
3. The rights in `deploy/sql/grants.sql`: counting and the key for the service only.
4. The firewall of the server, which lets nothing out to Google today.
5. Then, and not before, `HAS_SERVICE = True`.

## 11. The files

| File | Job |
|---|---|
| `address.py`, `path_words.json` | What may be sent of a link |
| `public.py` | Is every address of the site public? |
| `switch.py` | The settings |
| `keeper.py` | Counts, limits, pauses, makes the call |
| `google.py`, `stand_in.py` | The two kinds of answers |
| `tables.py`, `upkeep.py` | Hashes, matches, and deleting what has run out |
| `check.py`, `pages.py`, `wording.py` | What the rest of the app uses, the choice, and the texts of Google's part |
| `on_a_list.py` | The title and the main sentence while a list has the link, for both lists |

The database needs step 11 of `scripts/migrate_database.py`, also while the check is off.
`--undo-known-lists delete-known-lists` takes it back. Then everybody's choice is gone, and after
another update everybody is asked again.

# The CERT Polska Warning List

This is the approved design of stage 3, with the download job of stage 4a. CERT Polska publishes a list of sites that it considers dangerous. Tabbas keeps
a copy on its own server and looks there. Nobody is asked about a link, and nothing about a person,
a link or a message leaves the server.

**The real list was downloaded once, by hand, on 1 January 2027** (section 12). No result has ever used it: the tests have only invented entries.
The link model was partly trained and tested on this list, see `CREDITS.md`. So a match says nothing
about how good the model is, and no number about our accuracy has changed because of it.

## 12. Terms and format, as read on 1 January 2027

- The [page about the list](https://cert.pl/en/warning-list/) allows any use, also commercial. So everybody
  gets the results, also with a token. Nobody promises that the list is right or complete.
- Naming the source is not required, and it must not look as if CERT Polska worked with us or approved
  of us. We name the list, link to its page, use no logo, and say that we aren't connected.
- The [specification, version 2.3](https://hole.cert.pl/schema/certpl_lista_ostrzezen_api_v2.pdf) (Polish):
  `domains.txt` has one active name on each line. Names under an entry count too, the name above it
  doesn't. Names that were removed must stop counting. It asks for a download every 5 minutes.
- **The one real download:** 129,459 names in 2.7 MB, sent in 4 seconds as plain text with its length and the time. No repeats, no IP
  addresses, no line that we skip. 79 international names, all written as `xn--`. One entry was held back, a
  customer's site at Canva. With the exception in section 17 none is. All our checks accepted the list.
- **"Unchanged" can't be counted on.** The server sends both marks. But a second question 3 seconds later got another mark, one second
  older, and the whole list again. So several servers seem to answer, each with its own mark. We have to expect the whole list
  every time: about 0.8 GB a day, 24 GB a month.

## 13. Settings

| Name | Values | Standard |
|---|---|---|
| `CERT_WARNING_LIST` | `off`, `stand-in`, `on` | `off` |
| `CERT_WARNING_LIST_FOLDER` | the full path of the folder with the list | empty |

- **`on` works only on a server with the download job.** The folder has to belong to the user `tabbas-cert`, and the public
  site must not be able to write there. Anywhere else the list stays off and the admin overview says why. On the server nobody types these
  two lines: `sudo tabbas cert-list on` writes them, see [hosting.md](hosting.md), section 13.
- `stand-in` uses only a file that is marked as invented, and production refuses it. `on` uses only a
  file that is marked as real.
- A mistake here turns this list off and nothing else. It never touches the Google check or stops the app.
- While it is off there is no field in the API and nothing on the public pages. The admin overview has one
  line, "CERT list: off".

To try it on your own computer: make an empty folder and a text file with one invented name on each
line, run `python scripts/cert_list.py invent FOLDER NAMES.txt`, and set the two lines in `.env`.

## 14. The download

`fetch.py` uses only Python's standard library and nothing of the app. `scripts/cert_download.py` runs it every 5 minutes as the
user `tabbas-cert`, without the database, the keys or any link of a person. For every other user the real address is locked, so
a test or a run by mistake downloads nothing. It asks one fixed https address and
follows no redirect. It takes only status 200 with plain, uncompressed text. The length has to be stated, or
the text comes in pieces with a proper end. It stops after 10 seconds without data, after 60 seconds in
all, and above 20 MB. If the clock of the server and ours differ by more than 10 minutes, or the server
sends no time, the download is refused.

**Only if it changed.** If the server marks its answer (`ETag` or `Last-Modified`), the next question carries that mark, kept in
`marks.json`. Status 304, "unchanged", is believed only if we sent a mark, and it renews the time of our copy. The mark belongs to the
list in use, never to a refused one. An unusual mark is left out. Once a day the whole list is asked for in any case, so a
server that always says "unchanged" can't keep an old copy alive for more than about two days. With the real server this helps less than hoped, see section 12.

**What the job may do** (`deploy/cert/tabbas-cert.service`): write its own folder `/var/lib/tabbas-cert` and nothing else. It can't open
the settings, the keys, the models, the backups, the database or the sockets of the sites. The firewall lets this user out only to the name
service of the server and to https addresses outside: not to the server itself, its network, or the address where a cloud server keeps
its credentials. The firewall can't tie it to CERT Polska's one address, because that can change. That it asks only there is fixed in
`fetch.py`, which also checks the certificate. The public site got no new way out.

## 15. The file

`list_file.py` checks the text: valid UTF-8, at most 500,000 names, repeats count once. A line that is no name,
such as an IP address or a very long line, is skipped. If more than 1% of the lines are like that, the whole
list is refused. The new file is written beside the old one, saved to disk, read back, and put in its place in one
step. Until then the old one stays. Only one program at a time can do this.

**When too much changes.** Two limits hold for every new list:

| Compared with | Refused if |
|---|---|
| The list in use | More than 10% of its names are gone, or more than 10% of the new list is new. If the list in use is over 7 days old, 20% may be new |
| The list from about a day earlier | More than 20% of its names are gone, or more than 20% of the new list is new |

- The second limit stops many small changes in a row. For it, a copy is kept about every 3 hours. The newest one that is
  at least 24 hours old is used.
- **If there is no copy from a day earlier**, the oldest copy there is takes its place. So the limit holds from
  the first list on.
- A first list with fewer than 10,000 names is refused.
- What the limits can't stop: a change of just under 20% every day, or wrong names in small numbers.

**If a real large change is refused**, the last refused list is kept, never more than one, and the admin site
shows the numbers. The owner gets an alert. Nothing is accepted without a person:

1. `sudo tabbas cert-list review` on the server stops the downloads for as long as you read. It shows how many names there were and are,
   how many are gone and new, and the entries that would be held back. No other name is shown.
2. Type the number of names to use the list, or press Return to leave it. The downloads go on in both cases, also if you close the window.
3. The accepted list keeps the time of its download, so accepting never makes it look newer. Both
   limits count from it.

## 16. The copy in memory

- `reader.py` takes only a normal file in the folder: no link to another file, and never more than the size limit, also
  if the file grows while it is read. Every name, the number of names and the checksum are checked again.
- A thread looks for a new file every 30 seconds and loads it beside the old copy. No restart is needed.
- A missing, damaged or wrong new file changes nothing: the good copy stays until it is 24 hours old.
- **Age:** 24 hours from the start of the last successful download. A copy from the future isn't used. The time that the site
  has been running counts too, so turning the clock back can't keep an old copy alive. One gap is left: if the clock is
  turned back and the site restarts, a copy can be used for too long by that amount.

## 17. Which links match

The same reading of links as for Google decides what the site is. Invented entries here:
`shop-pay.example`, `login.bank-help.example`, `www.club.example`, `münchen-shop.example`, `ada-shop.netlify.app`, `netlify.app`, `host.example`, `home.pl`, `serwer123456.home.pl`. `tests/cert_links.json` has the same table, and the tests check it.

| # | Link | Result |
|---|---|---|
| 1 | `https://shop-pay.example/login` | Match |
| 2 | `https://www.shop-pay.example` | Match, under `shop-pay.example` |
| 3 | `https://pay.eu.shop-pay.example/x` | Match, under `shop-pay.example` |
| 4 | `https://login.bank-help.example` | Match |
| 5 | `https://bank-help.example` | No, the name above an entry |
| 6 | `https://mail.bank-help.example` | No, a neighbour of an entry |
| 7 | `https://club.example` | No, only www.club.example is an entry |
| 8 | `https://notshop-pay.example` | No, only the ending is alike |
| 9 | `https://shop-pay.example.safe.example` | No, the entry is only in front |
| 10 | `https://shop-pay.example.com` | No, another site |
| 11 | `https://SHOP-PAY.Example/LOGIN` | Match: capitals |
| 12 | `https://shop-pay.example./login` | Match: a dot at the end |
| 13 | `https://shop-pay.example:8443/login` | Match: a port |
| 14 | `shop-pay.example/login` | Match: no https:// |
| 15 | `https://münchen-shop.example` | Match: international name |
| 16 | `https://xn--mnchen-shop-thb.example` | Match: its other spelling |
| 17 | `https://shop%2Dpay.example` | Match: a coded character |
| 18 | `https://ｓｈｏｐ-ｐａｙ.example` | Match: wide letters |
| 19 | `http://203.0.113.7/login` | No, an IP address, and the list holds names |
| 20 | `http://3405803783/login` | No, the same IP address as one number |
| 21 | `https://paypal.com@shop-pay.example` | Match: bait before the @ |
| 22 | `https://shop-pay.example@paypal.com` | No, it opens paypal.com |
| 23 | `https://shop-pay.example\@paypal.com` | Match: what browsers open |
| 24 | `https://paypal.com\@shop-pay.example` | Match: what some other programs open |
| 25 | `https://paypal.com%40shop-pay.example` | Match: a disguised @ |
| 26 | `https://bit.ly/3InvEnt` | No, a short link: we can't see where it goes |
| 27 | `https://safe.example/go?url=https://shop-pay.example` | No, only the site itself counts |
| 28 | `https://ada-shop.netlify.app` | Match: one customer of a shared service |
| 29 | `https://ben-shop.netlify.app` | No, the entry netlify.app is held back |
| 30 | `ada@shop-pay.example` | Not looked up, an email address |
| 31 | `https://ben.host.example/x` | Match, under `host.example` |
| 32 | `https://www.serwer123456.home.pl` | Match, under `serwer123456.home.pl`: one customer of a shared service |
| 33 | `https://serwer777777.home.pl` | No, the entry home.pl is held back |

**Entries that are held back.** They would hit everybody on a shared service or a company's own site:

- endings that many sites share, such as `com.pl` or `github.io`, from the Public Suffix List that is packaged
  with tldextract. Nothing is downloaded while the site runs.
- shared and short-link services from our other lists, and the main sites and own names of known companies
- the services below. That copy of the Public Suffix List (April 2025) doesn't have them, also not in its private part.
  For home.pl it has only `homesklep.pl`.

**One exception: `my.canva.site`.** The Public Suffix List calls every name directly in front of it an ending. Each is one customer's
site, so an entry such as `ada.my.canva.site` counts, and `my.canva.site` itself stays held back. Canva's pages, as quoted by a search
on 1 January 2027, say that a free domain has a name that [can be changed and is never given to another brand](https://www.canva.com/help/changing-free-canva-domains/),
and that [its websites differ in the last part of the address](https://www.canva.com/help/publishing-websites-for-free/). We couldn't open the
pages themselves, and no quote shows the whole pattern. If it is wrong, one entry could warn about several customers. Other
endings of this kind are left as they are: for some of them the name in front is a region or a server.

The name of one customer there still counts, such as `serwer123456.home.pl`.

| Service | Names | Where it says that customers get their own names |
|---|---|---|
| home.pl | `home.pl` | [page](https://pomoc.home.pl/baza-wiedzy/darmowa-domena-na-serwerze-home-pl-i-inne-domeny) |
| IdoSell | `iai-shop.com` | [page](https://www.idosell.com/pl/infrastruktura-serwerowa-idosell/domeny-jak-je-zainstalowac/) |
| InfinityFree | `great-site.net` | [page](https://www.infinityfree.com/) |
| InfinityFree | `gamer.gd`, `gt.tc`, `infinityfree.me`, `page.gd`, `xo.je` | [page](https://forum.infinityfree.com/t/5-new-subdomain-options-are-now-available/113878) |
| InfinityFree | `free.je`, `freedev.app`, `freehosting.dev`, `freepage.cc`, `gamer.free`, `howto.rocks`, `ifree.page`, `infy.click`, `nfy.fyi`, `site.je` | [page](https://forum.infinityfree.com/t/11-new-free-subdomain-options-now-available/118868) |
| AwardSpace | `atwebpages.com`, `myartsonline.com`, `onlinewebshop.net` | [page](https://www.awardspace.com/kb/register-subdomain/) |
| x10Hosting | `x10.bz`, `x10.mx`, `x10.network` | [page](https://x10hosting.com/) |
| Tiiny Host | `tiiny.site` | [page](https://tiiny.host/docs/human/quickstart/) |
| Bolt | `bolt.host` | [page](https://support.bolt.new/bolt-cloud/hosting) |
| beehiiv | `beehiiv.com` | [page](https://www.beehiiv.com/support/article/12999491162391-understanding-domains-in-beehiiv) |
| Kajabi | `mykajabi.com` | [page](https://help.kajabi.com/en/articles/17175055-kajabi-default-subdomain-vs-custom-domain) |
| Podia | `podia.com` | [page](https://www.podia.com/features) |
| systeme.io | `systeme.io` | [page](https://systeme.io/free-dns-setup) |
| Ghost | `ghost.io` | [page](https://ghost.org/help/using-custom-domains/) |
| Free | `pages-perso.free.fr`, `free.fr`, `online.fr` | [page](https://assistance.free.fr/articles/620), [page](https://assistance.free.fr/articles/631) |
| OVHcloud | `ovh.net`, `hosting.ovh.net` | [page](https://docs.ovhcloud.com/en/guides/web-cloud/web-hosting/faq.md) |
| Hetzner | `your-server.de`, `clients.your-server.de` | [page](https://docs.hetzner.com/networking/dns/record-types/ptr-record) |
| Linode | `linodeusercontent.com` | [page](https://techdocs.akamai.com/cloud-computing/docs/configure-rdns-reverse-dns-on-a-compute-instance) |
| Vultr | `vultrusercontent.com` | [page](https://docs.vultr.com/products/load-balancer/configuration/networking/reverse-dns) |
| HOSTAFRICA | `hbuild.site` | [page](https://help.hostafrica.com/article/hostafrica-ai-website-builder) |
| Webnode | `webnode.cz` | [page](https://www.webnode.com/support/frequently-asked-questions/) |

Another service that isn't on any of these lists is not protected. Looked for without finding an official page that shows the
addresses of customers: `contaboserver.net`, `sky-shop.pl`, `ct8.pl`, `webnode.pl`, `one.com`, and the free addresses of Truehost.

## 18. Results

A match shows High risk. Our own score, what is saved, and the numbers of low, medium and high in the admin site stay
those of our own check. A review by an admin never hides a match.

| Case | Where it shows |
|---|---|
| Match | First result, details, scans, API |
| No match: "That doesn't show that the link is safe." | Only the details and the API, so that it can't sound reassuring |
| Too old, or no usable copy: "That says nothing about the link." | First result, details, API |

- If the entry is a name above the one in the link, the text says so: "lists host.example, and ben.host.example is part
  of it".
- With Google's list and this one there are two parts under "Why", and the main sentence is that for this list. When Google's
  match ends, only its part goes. High risk stays.
- If programs do not agree on where a link goes, and each list has another of the two places, the title and the sentence
  follow the place that a browser opens first. Each part says which place it is about. So the words for this list
  are never used for a place that only Google has.
- Invented entries carry "Test result, not from CERT Polska", and never the name or the link of the real list.
- In the API, `known_lists.cert.state` is `match`, `no_match`, `unavailable` (`reason`: `too-old`, `missing` or `failed`) or
  `not_checked` (no web link was entered). `site` is the site of the link, `entry` the name on the list, and `list_from`
  when the download began.

**The history looks again.** We don't save whether a site was on the list. So a saved scan shows what the list says now, and a
note says that. Of a message only the first 1,000 characters are saved. Later links, and a last word that may be
cut, aren't looked up again.

**When our own check can't run**, the answer stays 503 with the same `error` and `details`, and nothing is saved. If the list has the
link, two fields are added: `guidance` with the title and the sentence, and `known_lists` with `cert` alone. There is no verdict and no
score. The page shows the warning and "This result wasn't saved. Try again later for our own check." Without a match, without a
usable list, and while the list is off, the answer is byte for byte the one of before. Google is never asked then. In this version checks
of messages are off on a server, so a message with a listed link gets this warning too.

## 19. Numbers for the admin site

Two tables of the Google check are used again, under the names `cert` and `cert-test`. `known_list_state` has one row: the state, what is wrong and
from when our copy is. `known_list_counts` has the number of matches and of checks without a usable copy for each day,
and the numbers of names now. Nothing in them says which link or whose it was. There is no change to the database.

## 20. Speed and memory

Measured on a Mac with an M5 processor and invented names. A rented server is slower.

| | 130,000 names | 500,000 names |
|---|---|---|
| File | 3 MB | 11 MB |
| Memory for one copy | 13 MB | 52 MB |
| Most memory while a new copy is loaded | 32 MB | 125 MB |
| Loading, in the background | 1.2 seconds | 4.6 seconds |
| Reading one link and looking it up | 0.01 ms | 0.01 ms |
| A message of 10,000 characters | 6 ms | 7 ms |
| Longest wait of a lookup while a new copy loads | 4 ms | 11 to 156 ms |

The download job is a program of its own that runs for some seconds. On a virtual machine with Ubuntu on ARM it used up to 94 MB with
100,000 names and 290 MB with 500,000. Its limit is 400 MB.

On a virtual machine with 2 GB, 20 people checked without a pause while a new list of 129,000 names came every 10 seconds, and 1,001 MB
stayed free. Section 19 of `hosting.md` has all the numbers.

## 21. Before real use (stage 4)

1. Some days of downloads on a server with the list still off. One download can't show how many names change in a day, and so not
   whether our limits for big changes fit.
2. Some days on a rented server with a look at its memory. So far it was measured for minutes, on virtual machines.

Done in stage 4a: the download job, its firewall, the switch, the alerts, and a memory limit that fits the server.

## 22. The files

| File in `backend/known_lists/cert/` | Job |
|---|---|
| `fetch.py` | The download, locked for everybody but the job |
| `list_file.py` | Checks a list and replaces the file, both limits, accepting |
| `switch.py` | The settings |
| `held_back.py`, `shared_services.json` | Entries that don't count |
| `links.py` | The sites that a link or a message can lead to |
| `reader.py` | The copy in memory |
| `check.py`, `wording.py` | What the rest of the app uses, and the texts of this part. The title and the main sentence are in `../on_a_list.py` |

`scripts/cert_list.py` is the program for a person, and says what the alerts need. `scripts/cert_download.py` is what the timer runs.
On the server: `deploy/cert-list.sh`, `deploy/parts/cert.sh`, `deploy/cert/` and the part for `tabbas-cert` in `deploy/egress.sh`.

# The check against Google's list

This is the approved design of the check against Google Web Risk, and what of it is built. It is
written so that later stages need no other notes.

| Stage | What | State |
|---|---|---|
| 2 | Everything inside the public site, with invented answers from a stand-in | Built, off by default |
| 3 | Lists that are kept on our own server | Not designed here, needs its own decision |
| 4 | A small service of its own that alone holds the key and talks to Google | Not built, needs its own decision |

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
3. This person chose "Ask Google too". An empty `users.google_check` means that they were not asked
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
never hides a match. "We're not sure" never stands beside one.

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
| `check.py`, `pages.py`, `wording.py` | What the rest of the app uses, the choice, and all texts |

The database needs step 11 of `scripts/migrate_database.py`, also while the check is off.
`--undo-known-lists delete-known-lists` takes it back. Then everybody's choice is gone, and after
another update everybody is asked again.

# The words of a result

The approved texts, so that later stages use the same ones. Change a text here and in the code together.

**The idea.** Tabbas speaks first and says what to do. Google and CERT Polska are extra evidence underneath.
The order on every screen is: title, risk label, main sentence, the address with the real site highlighted, and
then the reasons and steps.

**Rules**

- A list result is never called certain, and never gets the words "confirm", "verified", "safe" or "reported before".
  "The list can be wrong or out of date." stands on the main result, not only among the details.
- Finding nothing never sounds reassuring.
- Nothing suggests that CERT Polska or Google works with us or approves of us.
- If only Google lists an address, its [rules for warnings](https://docs.cloud.google.com/web-risk/docs/user-warnings)
  ask for careful words: "may be dangerous", and never "treat it as dangerous". "Advisory provided by Google" stands
  only in Google's own part.
- Invented results always carry their test label.
- The score is shown only under "See every check". The API returns it as before.

**Where the texts are.** "API" means that the server words it and the pages show it as it is. "Page" means that only
the website has it.

## Our own result

| Result | Title | Main sentence | Where |
|---|---|---|---|
| Medium from the score alone, a link | Be careful with this link | It has some warning signs, but we can't tell if it's genuine. Don't sign in or pay through it. | API, `NOT_SURE` |
| The same, a message | Be careful with this message | It has some warning signs, but we can't tell if it's genuine. Don't sign in or pay through any link in it, and don't reply with codes or passwords. | API, `NOT_SURE` |
| Medium only because links weren't checked | Be careful with this message | We couldn't check every link, so we can't tell if this message is genuine. Don't sign in or pay through any link in it, and don't reply with codes or passwords. | API, `NOT_SURE` |
| Medium with a sign that has a name | Be careful with this link (message) | None, or the note about this link. Then "Before you trust it:" and the steps | Title: page |
| High, a link | Don't open this link | Our own check found strong warning signs. Don't type in any details either. | Page |
| High, a message | Don't reply to this message | Our own check found strong warning signs. Don't open its links, pay or share any details. | Page |
| High, a link and a message | Don't open any link in this message | Our own check found strong warning signs. Don't reply or share any details either. | Page |
| High, on a site of a company that we know | This link has strong warning signs | The note about this link: we are sometimes wrong there | Title: page |
| Low, a link | We found no strong warning signs | Still take care before you sign in or pay. Our check misses many dangerous links, so this doesn't prove it's safe. | Page |
| Low, a message | We found no strong warning signs | Still take care before you sign in or pay. This doesn't prove it's safe. | Page |
| Low, partly checked | Don't rely on this result | Not everything was checked. Then "Before you trust it:" and the steps | Text: API |
| Low, a short link | We can't tell where this link goes | The note about this link, then "Low risk doesn't prove that it's safe. Before you trust it:" and the steps | Text: API |
| Low, a name like that of a company | Look closely at the name of this site | Still take care … as for every low link. The note: Compare this address with the one you normally use. The name is like that of a company we know, and our check can miss such links. | Note: API |
| Low, a page that anyone could make | Anyone could have made this page | The same. The note: Check with the person or company it is said to come from, in a way you already trust. We cannot vouch for a page that anyone could have made. | Note: API |
| Reviewed by a person | Reviewed, no phishing found | Take care before you sign in or pay. A review doesn't prove that a site is safe: it can change, and it can send you on to another one. | Page |
| Known phishing | Don't open this link | It's known phishing. Don't type in any details either. | Page |
| Known phishing, with a message | Don't open any link in this message | The link you entered is known phishing. Don't reply or share any details either. | Page |

"This link hides where it goes", "This link doesn't go where it says it does" and "We can't tell where this link goes"
take the place of the titles for medium, high and low. With high risk the sentence then is "Our own check found strong
warning signs. Don't open it or type in any details."

## A list has the link

The title is "Don't open this link", and for a link inside a message "Don't open any link in this message". The label is
High risk. Title and sentence are `guidance` with the code `ON_A_LIST`, see `backend/known_lists/on_a_list.py`.

| Our own result | CERT Polska has it, also together with Google | Only Google has it |
|---|---|---|
| Low | Our own check didn't catch this, but it's on a warning list, so treat it as dangerous. | Our own check didn't flag this, but it's on a warning list, so it may be dangerous. |
| Medium or high | Our own check also found warning signs, and it's on a warning list, so treat it as dangerous. | Our own check also found warning signs, and it's on a warning list, so it may be dangerous. |
| Not complete | It's on a warning list, so treat it as dangerous. Our own check wasn't complete. | It's on a warning list, so it may be dangerous. Our own check wasn't complete. |
| Could not run at all | It's on a warning list, so treat it as dangerous. Our own check didn't run, so there is no score. | Never: Google isn't asked then |
| Medium, from before we saved why | It's on a warning list, so treat it as dangerous. | It's on a warning list, so it may be dangerous. |
| Known phishing | It's known phishing, and it's also on a warning list. Don't type in any details either. | The same |

- **Our own check could not run:** nothing is saved, and under "Why" stands "This result wasn't saved. Try again later for our own check."
- **A place that only some programs open:** "a site it can open is on a warning list" takes the place of "it's on a warning list".
- **A link in a message** (CERT only): "a link in it is on a warning list, so treat the message as dangerous."
- **Two places, two lists.** The title and the sentence follow the place that a browser opens first:

| A browser opens | Some programs open | Main sentence, our own result low | Each part says |
|---|---|---|---|
| `news.example`, only on Google's list | `shop-pay.example`, only on CERT's | Our own check didn't flag this, but it's on a warning list, so it may be dangerous. | Google: "This is about news.example, which is what a browser opens." CERT: "Some programs open shop-pay.example instead of news.example." |
| `shop-pay.example`, only on CERT's list | `news.example`, only on Google's | Our own check didn't catch this, but it's on a warning list, so treat it as dangerous. | CERT: "… lists the site that a browser opens with this link. shop-pay.example is in our copy …" Google: "This is about news.example, which some programs open instead of what a browser opens." |

- **Google's answer ends.** `after_expiry` has what comes then. If CERT Polska has the link too, its title and sentence, also
  where Google's came first until then. Otherwise our own title, label, sentence and steps. Google's part becomes
  "Check it again to ask Google."
- **Only invented lists:** "Test: don't open this link" and "This is a test result. Our own check didn't catch this, but it's on
  an invented test list." If a real list has it too, the real one decides.

### Under "Why"

| Part | Text |
|---|---|
| CERT Polska Warning List | CERT Polska, a national cyber security team in Poland, lists this site. shop-pay.example is in our copy from (date). The list can be wrong or out of date. |
| A name above it is listed | CERT Polska, a national cyber security team in Poland, lists host.example, and ben.host.example is part of it. This is from our copy of (date). The list can be wrong or out of date. |
| A link in a message | CERT Polska, a national cyber security team in Poland, lists a site that this message links to. shop-pay.example is in our copy from (date). The list can be wrong or out of date. |
| Only some programs open it | CERT Polska, a national cyber security team in Poland, lists a site that this link can open. Some programs open shop-pay.example instead of news.example. shop-pay.example is in our copy from (date). The list can be wrong or out of date. |
| Under each of these | "About the list" and "Tabbas isn't connected with or endorsed by CERT Polska." |
| Google's part | Its own heading, such as "Suspected deceptive site", then: Google lists this link, or the site it's on, as possibly unsafe. Attackers there may trick you into giving away passwords or card details. The list can be wrong or out of date. Then "Advisory provided by Google" and the links. |
| A review by a person | The sentence about the review, then: The warning list counts more here than our review. |

CERT Polska is "a" national team, because [it says itself](https://cert.pl/en/about-us/) that it does work of one of three.

## The question about Google

| Where | Text |
|---|---|
| Title | Add Google's list to your checks? |
| Text | Tabbas checks every link itself. For this extra check, we send Google the site name and ordinary words from the link. Its list can miss bad sites or list safe ones. What Google gets |
| Buttons, which look the same | Add Google's list / Tabbas only |
| Under them | You can change this later beside the form. |
| Tick box | Add Google's list to my checks |
| Under it | We send Google the site name and ordinary words from the link. Its list can miss bad sites or list safe ones. What Google gets |

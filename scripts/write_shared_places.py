"""
scripts/write_shared_places.py
==============================
Writes backend/link_rules/shared_places.json: places on the web where anyone can put up a page.

    python scripts/write_shared_places.py

The entries are written by hand, each with where it comes from.  Counts are read from
data/processed/shared_place_evidence_2026-12-27.json (scripts/shared_place_evidence.py), and
an entry stops the run if there are fewer than 40 addresses behind it.  Hosts said to be in
the Public Suffix List or in user_pages.json are looked up there.  A Wikidata entry (Q...)
has the address as its official website; the facts were read on 2026-12-27.

    add(hosts, service, who runs it, what people put there, evidence, paths)
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import tldextract

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES, CHECKS = PROJECT_ROOT / "backend" / "link_rules", PROJECT_ROOT / "backend" / "message_checks"

psl = (Path(tldextract.__file__).parent / ".tld_set_snapshot").read_text(encoding="utf-8").split("BEGIN PRIVATE")[1]
P: list[dict] = []


def in_psl(host: str) -> bool:
    return bool(re.search(rf"^(\*\.)?{re.escape(host)}$", psl, re.M))


def add(hosts: str, service: str, run_by: str | None, what: str, evidence: str, paths: str | None = None) -> None:
    for host in hosts.split():
        source = evidence
        if evidence == "psl":
            assert in_psl(host), host
            source = "Public Suffix List, private part, 2026-12-27"
        elif re.match(r"Q\d", evidence):
            entity, _, more = evidence.partition(" ")
            source = f"Wikidata {entity}, 2026-12-27: {more or 'official website'}"
        P.append({"host": host, "service": service, "run_by": run_by, "what": what, "evidence": source,
                  **({"paths": paths.split()} if paths else {})})


# messages
add('chat.whatsapp.com', 'WhatsApp', 'Meta', 'group invite', 'Q1049511 official website and developer')
add('whatsapp.com', 'WhatsApp', 'Meta', 'channel', 'Q1049511 official website and developer', 'channel')
add('wa.me', 'WhatsApp', 'Meta', 'chat', 'companies.json: certificate 2026-12-27; Wikidata Q1049511')
add('t.me telegram.me', 'Telegram', 'Telegram FZ-LLC', 'channel', 'user_pages.json; Wikidata Q15616276 for who runs Telegram')
add('telegra.ph', 'Telegraph', 'Telegram FZ-LLC', 'page', 'Q115250490 official website and owner')
add('discord.gg', 'Discord', 'Discord', 'group invite', 'Q22907849')
add('discord.com', 'Discord', 'Discord', 'group invite', 'Q22907849', 'invite')
# Google
add('drive.google.com', 'Google Drive', 'Google', 'file', 'Q125851182 official website and developer')
add('docs.google.com', 'Google Docs', 'Google', 'file', 'Q125464341 official website and owner')
add('forms.google.com', 'Google Forms', 'Google', 'form', 'Q47014869 official website and developer')
add('forms.gle', 'Google Forms', 'Google', 'form', 'user_pages.json; Wikidata Q47014869 for who runs Google Forms')
add('sites.google.com', 'Google Sites', 'Google', 'site', 'Q623456 official website and owner')
add('groups.google.com', 'Google Groups', 'Google', 'page', 'Q840820 official website and owner')
add('youtube.com youtu.be', 'YouTube', 'Google', 'video', 'Q866 official website and owner')
add('blogger.com', 'Blogger', 'Google', 'site', 'Q171186 official website and owner')
# files and forms
add('dropbox.com', 'Dropbox', 'Dropbox', 'file', 'Q142539 official website and owner', 's sh scl l t transfer')
add('onedrive.live.com', 'OneDrive', 'Microsoft', 'file', 'Q864889 official website and owner')
add('1drv.ms', 'OneDrive', 'Microsoft', 'file', 'user_pages.json; Wikidata Q864889 for who runs OneDrive')
add('sharepoint.com', 'SharePoint', 'Microsoft', 'file', 'companies.json; Wikidata Q18833 for the developer')
add('forms.office.com forms.cloud.microsoft', 'Microsoft Forms', 'Microsoft', 'form', 'user_pages.json; companies.json for office.com')
add('box.com', 'Box', 'Box', 'file', 'Q4951483', 's v file')
add('mediafire.com', 'MediaFire', 'MediaFire', 'file', 'Q1139037')
add('wetransfer.com', 'WeTransfer', 'WeTransfer', 'file', 'Q15142862')
add('scribd.com', 'Scribd', 'Scribd', 'file', 'Q1467888')
add('issuu.com', 'Issuu', 'Issuu', 'file', 'Q1982075')
add('slideshare.net', 'SlideShare', 'Scribd', 'file', 'Q1426432')
add('archive.org', 'Internet Archive', 'Internet Archive', 'file', 'Q461', 'details download')
add('web.archive.org', 'Internet Archive', 'Internet Archive', 'copy of a page', 'Q461 for who runs archive.org')
add('fiverr.com', 'Fiverr', 'Fiverr', 'page', 'Q5410132 official website and operator')
add('snapchat.com', 'Snapchat', 'Snap Inc.', 'page', 'Q333618 official website and developer', 'add')
add('typeform.com', 'Typeform', 'Typeform', 'form', 'Q24910393')
add('jotform.com', 'Jotform', 'Jotform', 'form', 'Q24959818')
add('surveymonkey.com', 'SurveyMonkey', 'SurveyMonkey', 'form', 'Q162852')
add('airtable.com', 'Airtable', 'Airtable', 'form', 'Q23016614')
add('canva.com', 'Canva', 'Canva', 'page', 'Q23498528', 'design')
add('my.canva.site', 'Canva', 'Canva', 'site', 'psl')
add('notion.so', 'Notion', 'Notion Labs', 'page', 'Public Suffix List, private part, 2026-12-27: named as the site of Notion Labs')
add('notion.site', 'Notion', 'Notion Labs', 'page', 'psl')
add('trello.com', 'Trello', 'Atlassian', 'page', 'Q7838011 official website and owner')
add('figma.com', 'Figma', 'Figma', 'file', 'Q96186334 official website and developer', 'file design proto board')
add('calendly.com', 'Calendly', 'Calendly', 'page', 'Q111946817')
# hosting
add('vercel.app', 'Vercel', 'Vercel Inc.', 'site', 'psl')
add('netlify.app', 'Netlify', 'Netlify', 'site', 'psl')
add('github.io', 'GitHub Pages', 'GitHub', 'site', 'psl')
add('gitlab.io', 'GitLab Pages', 'GitLab', 'site', 'psl')
add('pages.dev', 'Cloudflare Pages', 'Cloudflare', 'site', 'psl')
add('workers.dev', 'Cloudflare Workers', 'Cloudflare', 'site', 'psl')
add('r2.dev', 'Cloudflare storage', 'Cloudflare', 'file', 'psl')
add('trycloudflare.com', 'Cloudflare Tunnel', 'Cloudflare', 'site', 'psl')
add('web.app firebaseapp.com', 'Firebase', 'Google', 'site', 'psl')
add('appspot.com run.app', 'Google Cloud', 'Google', 'site', 'psl')
add('blogspot.com', 'Blogger', 'Google', 'site', 'psl')
add('azurewebsites.net', 'Azure', 'Microsoft', 'site', 'psl')
add('blob.core.windows.net web.core.windows.net', 'Azure storage', 'Microsoft', 'file', 'Public Suffix List, private part, 2026-12-27')
add('amplifyapp.com', 'AWS Amplify', 'Amazon', 'site', 'psl')
add('s3.amazonaws.com', 'Amazon S3', 'Amazon', 'file', 'psl')
add('cloudfront.net', 'Amazon CloudFront', 'Amazon', 'site', 'psl')
add('herokuapp.com', 'Heroku', 'Heroku', 'site', 'psl')
add('onrender.com', 'Render', 'Render', 'site', 'psl')
add('fly.dev', 'Fly.io', 'Fly.io', 'site', 'psl')
add('replit.app repl.co', 'Replit', 'Replit', 'site', 'psl')
add('glitch.me', 'Glitch', 'Glitch', 'site', 'psl')
add('ngrok.io ngrok.app ngrok-free.app', 'ngrok', 'ngrok', 'site', 'psl')
add('deno.dev', 'Deno Deploy', 'Deno Land', 'site', 'psl')
add('streamlit.app', 'Streamlit', 'Snowflake', 'site', 'psl')
add('lovable.app', 'Lovable', 'Lovable', 'site', 'psl')
add('bubbleapps.io', 'Bubble', 'Bubble', 'site', 'psl')
add('typedream.app', 'Typedream', 'Typedream', 'site', 'psl')
add('duckdns.org', 'DuckDNS', 'DuckDNS', 'site', 'psl')
add('ddns.net no-ip.org zapto.org hopto.org', 'No-IP', 'No-IP', 'site', 'psl')
add('altervista.org', 'Altervista', 'Altervista', 'site', 'psl')
add('pantheonsite.io', 'Pantheon', 'Pantheon', 'site', 'psl')
# site builders
add('wordpress.com', 'WordPress.com', 'Automattic', 'site', 'Q2001888 official website and owner')
add('weebly.com', 'Weebly', 'Block', 'site', 'Q2705110 official website and description; the owner of square.site in the Public Suffix List')
add('wixsite.com wixstudio.com wixstudio.io', 'Wix', 'Wix', 'site', 'psl')
add('webflow.io', 'Webflow', 'Webflow', 'site', 'psl')
add('framer.website framer.app', 'Framer', 'Framer', 'site', 'psl')
add('carrd.co', 'Carrd', 'Carrd', 'site', 'psl')
add('square.site', 'Square Online', 'Block', 'shop', 'psl')
add('myshopify.com', 'Shopify', 'Shopify', 'shop', 'psl')
add('gitbook.io', 'GitBook', 'GitBook', 'page', 'Q114839057')
add('neocities.org', 'Neocities', 'Neocities', 'site', 'Q17071099')
add('strikingly.com', 'Strikingly', 'Strikingly', 'site', 'Q18385833')
add('bigcartel.com', 'Big Cartel', 'Big Cartel', 'shop', 'Q120733814')
add('godaddysites.com', 'GoDaddy website builder', 'GoDaddy', 'site', 'user_pages.json; companies.json for GoDaddy')
add('tumblr.com', 'Tumblr', 'Automattic', 'page', 'Q384060 official website and owner')
# pages of people
add('linktr.ee', 'Linktree', 'Linktree', 'page', 'Q96177589')
add('beacons.ai', 'Beacons', 'Beacons', 'page', 'Q117798095')
add('medium.com', 'Medium', 'Medium', 'page', 'Q16186120')
add('substack.com', 'Substack', 'Substack', 'page', 'Q63435709')
add('patreon.com', 'Patreon', 'Patreon', 'page', 'Q15861362')
add('ko-fi.com', 'Ko-fi', 'Ko-fi', 'page', 'Q77949925')
add('buymeacoffee.com', 'Buy Me a Coffee', 'Buy Me a Coffee', 'page', 'Q108939982')
add('gofundme.com', 'GoFundMe', 'GoFundMe', 'page', 'Q5574625', 'f')
add('kickstarter.com', 'Kickstarter', 'Kickstarter', 'page', 'Q34755', 'projects')
add('indiegogo.com', 'Indiegogo', 'Indiegogo', 'page', 'Q6024522', 'projects')
# shops and payment pages
add('selar.co', 'Selar', 'Selar', 'shop', 'Q131936954')
add('gumroad.com', 'Gumroad', 'Gumroad', 'shop', 'Q11221981')
add('etsy.com', 'Etsy', 'Etsy', 'shop', 'Q1353939', 'shop listing')
add('eventbrite.com', 'Eventbrite', 'Eventbrite', 'page', 'Q5416738', 'e o')
add('meetup.com', 'Meetup', 'Meetup', 'page', 'Q1625371')
add('paypal.me', 'PayPal.Me', 'PayPal', 'payment page', 'companies.json: certificate 2026-12-27')
add('buy.stripe.com donate.stripe.com', 'Stripe', 'Stripe', 'payment page', 'user_pages.json; companies.json for stripe.com')
add('jiji.ng', 'Jiji', 'Jiji', 'shop', 'Q39059538')
add('nairaland.com', 'Nairaland', 'Nairaland', 'page', 'Q6959743')
add('craigslist.org', 'Craigslist', 'Craigslist', 'page', 'Q788500')
# social media
add('facebook.com', 'Facebook', 'Meta', 'page', 'Q355 official website and owner')
add('instagram.com', 'Instagram', 'Meta', 'page', 'Q209330 official website and owner')
add('threads.com threads.net', 'Threads', 'Meta', 'page', 'Q120281745 official website and owner')
add('linkedin.com', 'LinkedIn', 'LinkedIn', 'page', 'Q213660 official website and operator', 'in company pulse posts groups events feed jobs')
add('reddit.com', 'Reddit', 'Reddit', 'page', 'Q1136 official website and owner', 'r u user')
add('pinterest.com', 'Pinterest', 'Pinterest', 'page', 'Q255381 official website and owner')
add('quora.com', 'Quora', 'Quora', 'page', 'Q51711')
add('soundcloud.com', 'SoundCloud', 'SoundCloud', 'page', 'Q568769')
add('bsky.app', 'Bluesky', 'Bluesky', 'page', 'Q78194383 official website and operator')
add('vimeo.com', 'Vimeo', 'Vimeo', 'video', 'Q156376')
add('dailymotion.com', 'Dailymotion', 'Dailymotion', 'video', 'Q769222')
add('github.com', 'GitHub', 'GitHub', 'page', 'Q364')
add('gist.github.com', 'GitHub Gist', 'GitHub', 'file', 'user_pages.json; Wikidata Q364')
add('bitbucket.org', 'Bitbucket', 'Atlassian', 'file', 'Q2493781 official website and owner')
add('gitlab.com', 'GitLab', 'GitLab', 'file', 'Q16639197')
add('huggingface.co', 'Hugging Face', 'Hugging Face', 'page', 'Q108943604', 'spaces datasets')
add('x.com twitter.com', 'X', 'X Corp.', 'page', 'Q918 official website and owner')
add('tiktok.com', 'TikTok', 'TikTok', 'video', 'Q48938223')
OWN = "company_evidence_2026-12-27.json for who runs it; pages of others there: {} links in the phishing rows of dataset_v3.2"
def seen(n): return OWN.format(n)
add('evernote.com', 'Evernote', 'Evernote', 'page',seen(20), 'shard')
add('lite.evernote.com', 'Evernote', 'Evernote', 'page',seen(9))
add('share.evernote.com', 'Evernote', 'Evernote', 'page',seen(2))
add('teams.live.com', 'Microsoft Teams', 'Microsoft', 'group invite', 'companies.json for who runs live.com; invitations of others there: 5 links in the phishing rows of dataset_v3.2', 'l')
add('checkout.shopify.com', 'Shopify', 'Shopify', 'shop',seen(5))
add('forms.monday.com', 'monday.com', 'monday.com', 'form',seen(2))
add('form.asana.com', 'Asana', 'Asana', 'form',seen(1))
add('workdrive.zoho.com', 'Zoho WorkDrive', 'Zoho', 'file',seen(1))
add('opensea.io', 'OpenSea', 'OpenSea', 'page',seen(2), 'collection')
add('messenger.com', 'Messenger', 'Meta', 'chat', 'companies.json for who runs it; chat links there: 2 links in the phishing rows of dataset_v3.2', 't')
for h in ('ncv.microsoft.com','ecv.microsoft.com'):
    add(h, 'a form service of Microsoft', 'Microsoft', 'form', 'companies.json for who runs microsoft.com; pages of others there: 1 link in the phishing rows of dataset_v3.2')
add('answers.microsoft.com', 'Microsoft Community', 'Microsoft', 'page', 'companies.json for who runs microsoft.com; pages of others there: 1 link in the phishing rows of dataset_v3.2')
add('docusign.net', 'Docusign', 'Docusign', 'file', 'companies.json for who runs it; documents of others there: 3 links in the phishing rows of dataset_v3.2', 'signing')
add('docs.zoom.us', 'Zoom Docs', 'Zoom', 'file', 'companies.json for who runs zoom.us; pages of others there: 1 link in the phishing rows of dataset_v3.2')
E = json.load((PROJECT_ROOT/'data/processed/shared_place_evidence_2026-12-27.json').open(encoding='utf-8'))
def cc(*places):
    parts=[]
    for x in places:
        n=E['addresses'][x]; assert n['addresses']>=40,x
        parts.append(f"{n['addresses']} addresses"+(f" under {n['hosts']} names" if n['hosts']>1 else '')+(f" below {x}" if len(places)>1 else ''))
    return 'shared_place_evidence_2026-12-27.json: '+', '.join(parts)+' in the index of CC-MAIN-2026-43'
L = '; companies.json for who runs it'
M = '; company_evidence_2026-12-27.json for who runs it'
for p in P:
    if p['host']=='whatsapp.com': p['paths'].append('catalog'); p['evidence']+='; '+cc('whatsapp.com/catalog')
    if p['host']=='dropbox.com': p['paths'].append('request'); p['evidence']+='; '+cc('dropbox.com/request')
add('photos.google.com', 'Google Photos', 'Google', 'file', 'Q20007086 official website and owner; '+cc('photos.google.com/share'), 'share')
add('gemini.google.com', 'Gemini', 'Google', 'page', 'Q116698014 official website and owner; '+cc('gemini.google.com/share', 'gemini.google.com/gem'), 'share gem')
add('notebooklm.google.com', 'Google NotebookLM', 'Google', 'page', cc('notebooklm.google.com/notebook')+'; Wikidata Q124559107 for who runs it', 'notebook')
add('calendar.google.com', 'Google Calendar', 'Google', 'page', 'calendars of others there: 6 genuine addresses in the training crawl; companies.json for who runs google.com', 'calendar')
add('paypal.com', 'PayPal', 'PayPal', 'payment page', cc('paypal.com/ncp', 'paypal.com/donate', 'paypal.com/paypalme', 'paypal.com/cgi-bin/webscr')+L, 'ncp donate paypalme cgi-bin/webscr')
add('venmo.com', 'Venmo', 'Venmo', 'payment page', cc('venmo.com/u')+L, 'u')
add('wise.com', 'Wise', 'Wise', 'payment page', cc('wise.com/pay')+L, 'pay')
add('checkout.revolut.com', 'Revolut', 'Revolut', 'payment page', cc('checkout.revolut.com/')+L)
add('invoice.stripe.com', 'Stripe', 'Stripe', 'payment page', cc('invoice.stripe.com/')+L)
add('paystack.shop', 'Paystack', 'Paystack', 'shop', cc('paystack.shop/')+'; same name servers as paystack.com')
add('flutterwave.com', 'Flutterwave', 'Flutterwave', 'payment page', cc('flutterwave.com/pay', 'flutterwave.com/store', 'flutterwave.com/donate')+'; certificate shows no owner', 'pay store donate')
add('paper.dropbox.com', 'Dropbox Paper', 'Dropbox', 'file', cc('paper.dropbox.com/')+L)
add('xd.adobe.com', 'Adobe XD', 'Adobe', 'file', cc('xd.adobe.com/view')+L, 'view')
add('share.icloud.com', 'iCloud', 'Apple', 'file', cc('share.icloud.com/')+'; certificate of Apple Inc.')
add('forms.zoho.com', 'Zoho Forms', 'Zoho', 'form', 'form of another there: 1 genuine address in the training crawl'+M)
add('zohopublic.com', 'Zoho', 'Zoho', 'form', cc('zohopublic.com/')+'; 12 links in the phishing rows of dataset_v3.2; name servers of zohocorp.com')
add('share.hsforms.com', 'hsforms.com', None, 'form', cc('share.hsforms.com/')+'; who runs it is not proven')
add('drive.proton.me', 'Proton Drive', 'Proton', 'file', cc('drive.proton.me/')+M)
add('powerforms.docusign.net', 'Docusign', 'Docusign', 'form', cc('powerforms.docusign.net/')+L)
for t in ('pl', 'pt', 'ua', 'ro'): add('olx.'+t, 'OLX' if t!='pt' else 'olx.pt', 'OLX' if t!='pt' else None, 'page', cc(f'olx.{t}/d')+(M if t!='pt' else '; who runs it is not proven'), 'd')
add('linktree.com', 'Linktree', 'Linktree', 'page', 'Wikidata P11079 (Linktree ID), 2026-12-27; '+cc('linktree.com/'))
add('outlook.office365.com', 'Microsoft Bookings and shared calendars', 'Microsoft', 'page', cc('outlook.office365.com/book', 'outlook.office365.com/owa/calendar')+L, 'book owa/calendar')
add('outlook.office.com', 'Microsoft Bookings and shared calendars', 'Microsoft', 'page', cc('outlook.office.com/book', 'outlook.office.com/bookwithme', 'outlook.office.com/owa/calendar')+L, 'book bookwithme owa/calendar')
add('gumtree.com', 'Gumtree', 'Gumtree', 'page', cc('gumtree.com/p')+M, 'p')
add('invite.viber.com', 'Viber', 'Viber Media', 'group invite', 'Wikidata P10230 (Viber group ID), 2026-12-27; '+cc('invite.viber.com/')+'; certificate of Viber Media')
add('base44.app', 'Base44', 'Wix.com', 'site', cc('base44.app/')+'; Wikidata Q134980661 for who owns Base44')
add('telegram.dog', 'telegram.dog', None, 'channel', cc('telegram.dog/')+'; who runs it is not proven')
add('selar.com', 'selar.com', None, 'shop', cc('selar.com/')+'; who runs it is not proven')
for h in sorted(E['certificates']):
    if h.startswith('blogspot.') and h!='blogspot.com' and E['certificates'][h].get('names')==['blogspot.com']:
        add(h, 'Blogger', 'Google', 'page', 'shared_place_evidence_2026-12-27.json: answers with the certificate of blogspot.com')
have={p['host'] for p in P}
for h in sorted(set(re.findall(r'^(s3[.-](?:website[.-])?[a-z0-9-]+\.amazonaws\.com(?:\.cn)?)$',psl,re.M))):
    if h not in have and not re.search('accesspoint|object-lambda|dualstack|global|fips|deprecated',h): add(h,'Amazon S3','Amazon','file','psl')
for p in P:
    if p['host']=='dropbox.com':
        p['paths'].append('c'); p['evidence']+='; path c: 8 links in the phishing rows of dataset_v3.2'
ABOUT = "Places where anyone can put up a page, a file, a form or an invitation. Being here is no sign of danger and no sign of safety. host covers every name in front of it. With paths, only addresses that start with one of them count. With official_paths (from user_pages.json), the start page and those addresses are the own pages of the service, and everything else is a page of a user. run_by is the company behind the service, or the service itself where no other owner was found. Every line has its source; nothing is from memory. Facts were looked up on 2026-12-27."
SRC = {"shared_place_evidence_2026-12-27.json":"Made by scripts/shared_place_evidence.py: how many addresses the index of Common Crawl has there, and who the certificate names. Counts only.","Phishing rows of dataset_v3.2":"Links that TweetFeed, CERT Polska, PhreshPhish or Phishing.Database reported on a site that a company runs itself. They show that others can put pages there. Only counts are given.","Public Suffix List":"The private part names the company that asked for the entry. The copy in the package tldextract was read.","Wikidata":"The entity has this address as its official website; where it says so, owner, operator or developer was read as well.","companies.json, user_pages.json":"Lists of the message checks in this project."}
user_pages = json.loads((CHECKS / "user_pages.json").read_text(encoding="utf-8"))
for p in P:
    if p["host"] in user_pages["official_paths"]:
        p["official_paths"] = user_pages["official_paths"][p["host"]]
    if "user_pages.json" in p["evidence"]:
        assert p["host"] in user_pages["hosts"], p["host"]
assert len({p["host"] for p in P}) == len(P)
(RULES / "shared_places.json").write_text(
    json.dumps({"about": ABOUT, "sources": SRC, "places": P}, ensure_ascii=False, indent=1), encoding="utf-8")
print(len(P), "places")

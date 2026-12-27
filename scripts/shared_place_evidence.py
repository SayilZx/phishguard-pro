"""
scripts/shared_place_evidence.py
================================
Evidence for places where people put up pages of their own on the site of a company.

    python scripts/shared_place_evidence.py

Three questions, all to sources that version 3 used:

  addresses     how many different addresses under a host or path the index of Common Crawl
                has (July to October 2026, not the crawl of the test).  Many addresses below
                ``/pay/`` show that customers have pages there.  Only the blocks that begin
                with the address are read, two at most, and only counts are kept.
  certificates  the owner and the names on the certificate of a service's own domain
  entities      official websites, owner, operator and developer in Wikidata

The answers are in data/processed/shared_place_evidence_2026-12-27.json.  They hold names of
hosts and counts, no full address.  A finished answer is not asked again.
"""

from __future__ import annotations

import gzip
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts import build_url_dataset_v3 as v3
from scripts.company_evidence import ask, certificate, name_servers

OUTPUT = PROJECT_ROOT / "data" / "processed" / "shared_place_evidence_2026-12-27.json"
CRAWL = "validation"            # CC-MAIN-2026-43
PLACES = """
api.whatsapp.com/ whatsapp.com/catalog whatsapp.com/channel call.whatsapp.com/ chat.whatsapp.com/ wa.me/
drive.google.com/ drive.usercontent.google.com/ photos.google.com/share colab.research.google.com/
colab.research.google.com/drive calendar.google.com/calendar gemini.google.com/share gemini.google.com/gem
notebooklm.google.com/notebook paypal.com/ncp paypal.com/donate paypal.com/us/paypalme paypal.com/gb/paypalme
paypal.com/paypalme venmo.com/u wise.com/pay checkout.revolut.com/ invoice.stripe.com/ paystack.com/pay
paystack.com/buy paystack.shop/ flutterwave.com/pay flutterwave.com/store paper.dropbox.com/ dropbox.com/request
xd.adobe.com/view documentcloud.adobe.com/link share.icloud.com/ forms.zoho.com/ zohopublic.com/
forms.zohopublic.com/ app.hubspot.com/documents share.hsforms.com/ figma.com/proto figma.com/community figma.com/@
drive.proton.me/ chatgpt.com/share chatgpt.com/g powerforms.docusign.net/ vinted.com/member vinted.com/items
vinted.fr/member vinted.co.uk/member olx.pl/d olx.pt/d olx.ua/d olx.ro/d olx.com.br/ gumtree.com/p snapchat.com/add
snapchat.com/@ snapchat.com/t open.kakao.com/ invite.viber.com/ blogspot.com.ng/ blogspot.co.uk/ base44.app/
telegram.dog/ selar.com/ selar.co/ linkedin.com/slink maps.app.goo.gl/
figma.com/make figma.com/site figma.com/slides figma.com/design figma.com/file zoom.us/rec us02web.zoom.us/rec linktree.com/
business.facebook.com/ outlook.office365.com/book outlook.office365.com/owa/calendar outlook.office.com/book
outlook.office.com/bookwithme outlook.office.com/owa/calendar web.whatsapp.com/send flutterwave.com/donate
paypal.com/cgi-bin/webscr
""".split()
CERTIFICATES = """
selar.com selar.co telegram.dog t.me telegram.me paystack.shop paystack.com share.icloud.com gloworld.com blogspot.com
blogspot.com.ng blogspot.co.uk invite.viber.com open.kakao.com base44.app sportybet.com 9mobile.com.ng opayweb.com
flutterwave.com paystack.co npower.gov.ng zohopublic.com hsforms.com olx.pt olx.pl vinted.com
""".split()
# Blogger's country addresses that occur in the data of version 3.2
CERTIFICATES += [f"blogspot.{ending}" for ending in """
sn tw fi hr md li is bg ug am lu mk be com.cy lt ba com.eg com.es com.by co.ke com.ee qa co.id com.mt al cl rs
com.co gr pe si com.uy com.ar co.il com.tr nl kr it ca co.za mx fr my in sk co.at se de ch ae dk com.br cz
co.nz ro sg ie hk hu jp pt com.au no ru
""".split()]
ENTITIES = {"Q128033530": "OPay", "Q5570033": "Globacom", "Q134980661": "Base44", "Q124559107": "Gemini Notebook",
            "Q116698014": "Gemini", "Q20007086": "Google Photos", "Q96755544": "N-Power (Nigeria)"}


def key_of(place: str) -> str:
    host, _, path = place.partition("/")
    name = ",".join(reversed(host.split(".")))
    return f"{name})/{path.lower()}" if path else name


def addresses(index: v3.Crawl, place: str) -> dict:
    """Different addresses under ``place`` in at most two blocks of the index."""
    key, whole = key_of(place), "/" in place.rstrip("/")
    found, blocks = set(), list(index.span(key))
    for number in blocks[:2]:
        _, file, offset, length, _ = index.lines[number].split("\t")
        address = f"https://data.commoncrawl.org/cc-index/collections/{index.name}/indexes/{file}"
        for line in gzip.decompress(v3.v2._get(address, int(offset), int(length))).decode("utf-8", "replace").splitlines():
            name = line.split(" ", 1)[0]
            rest = name[len(key):]
            if name.startswith(key) and (rest[:1] in ("/", "?") if whole and key[-1] != "@" else rest[:1] in (")", ",") or key[-1] == "@"):
                found.add(name)
        time.sleep(0.5)
    hosts = {name.split(")")[0] for name in found}
    return {"addresses": len(found), "hosts": len(hosts), "blocks_read": min(len(blocks), 2), "blocks": len(blocks)}


def main() -> None:
    report = json.loads(OUTPUT.read_text(encoding="utf-8")) if OUTPUT.exists() else {
        "about": "Evidence for backend/link_rules/shared_places.json. Made by scripts/shared_place_evidence.py. Counts "
                 "and names of hosts only.", "looked_up": "2026-12-27", "crawl": v3.CRAWLS[CRAWL],
        "addresses": {}, "certificates": {}, "entities": {}}

    def save() -> None:
        OUTPUT.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    index = v3.Crawl(CRAWL)
    for place in PLACES:
        if place not in report["addresses"]:
            report["addresses"][place] = addresses(index, place)
            save()
    for domain in CERTIFICATES:
        if domain not in report["certificates"]:
            report["certificates"][domain] = {**certificate(domain), "name_servers": name_servers(domain)}
            save()
    if missing := [entity for entity in ENTITIES if entity not in report["entities"]]:
        wanted = " ".join(f"wd:{entity}" for entity in missing)
        for row in ask(f"""SELECT ?i ?kind ?value WHERE {{ VALUES ?i {{ {wanted} }}
            {{ ?i wdt:P856 ?value BIND("official website" AS ?kind) }} UNION
            {{ ?i (wdt:P127|wdt:P137|wdt:P178|wdt:P749) ?o . ?o rdfs:label ?value FILTER(lang(?value) = "en")
               BIND("owner, operator or developer" AS ?kind) }} }}"""):
            entry = report["entities"].setdefault(row["i"].rsplit("/", 1)[1], {"name": ENTITIES[row["i"].rsplit("/", 1)[1]]})
            entry.setdefault(row["kind"], []).append(row["value"])
        save()


if __name__ == "__main__":
    main()

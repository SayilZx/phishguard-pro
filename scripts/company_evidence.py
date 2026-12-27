"""
scripts/company_evidence.py
===========================
Looks up which domains belong to the companies in scripts/company_candidates.txt.

    python scripts/company_evidence.py look-up   # asks Wikidata, then each domain's certificate
    python scripts/company_evidence.py write     # backend/link_rules/companies_more.json

The names in the list of candidates are only names.  A domain is never taken from there
or from memory.  It comes from

  * Wikidata: an official website of the entity (P856), as the live query service gives it.
    Entries with an end date, or marked as wrong, are not used,
  * the certificate of that site, when it names the company as its owner, and the other
    names on such a certificate that contain the company's name.

The domains in CHECK_BY_CERTIFICATE are in lists of this project already, without
evidence.  They count only if the certificate names the company.

What is contacted: query.wikidata.org, and the domains found.  Of a domain only the public
certificate is read (no page is asked for) and its name servers, which show whether the
name is parked or for sale.  Domains on a list of phishing or fraud are not contacted,
unless they are among the 100,000 most linked sites, where such an entry means one page
that somebody put there and not the site (the data of version 3 has the same rule).

Anyone can edit Wikidata, and names lapse, so Wikidata alone is not enough.  Something else
has to speak for the domain: it is among Majestic's million most linked sites, or Wikipedia
links to it and it answers with a valid certificate, or its ending is reserved for banks or
public bodies.  Otherwise, and when it is parked or on a list of phishing, a domain is
written to ``unconfirmed``.  Some networks do not answer for some sites (crypto exchanges in
Nigeria, for example), so a failed connection alone is no reason.  A body that Wikidata
says has ended is used only if a certificate still names it.
"""

import argparse
import json
import re
import socket
import ssl
import sys
import time
import unicodedata
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.message_checks.user_pages import is_user_page
from scripts import build_everyday_data as everyday
from scripts.build_url_dataset_v3 import v2, listed_as_bad

CANDIDATES = PROJECT_ROOT / "scripts" / "company_candidates.txt"
LISTED     = PROJECT_ROOT / "backend" / "message_checks" / "companies.json"
OUTPUT     = PROJECT_ROOT / "backend" / "link_rules" / "companies_more.json"
EVIDENCE   = PROJECT_ROOT / "data" / "processed" / "company_evidence_2026-12-27.json"
SERVICE    = "https://query.wikidata.org/sparql?"

# Companies with addresses in companies.json or scripts/fresh_test_sites.py that nothing confirmed yet
CHECK_BY_CERTIFICATE = {
    "Paystack": ["paystack.com", "paystack.co"], "Flutterwave": ["flutterwave.com"], "Remita": ["remita.net"],
    "Cowrywise": ["cowrywise.com"], "Lotus Bank": ["lotusbank.com"], "Parallex Bank": ["parallexbank.com"],
    "PremiumTrust Bank": ["premiumtrustbank.com"], "Optimus Bank": ["optimusbank.com"],
    "Sterling Bank": ["sterling.ng"], "AXA Mansard": ["axamansard.com"], "NIBSS": ["nibss-plc.com.ng"],
    "Jumia": ["jumia.com.ng", "jumia.co.ke", "jumia.com.eg", "jumia.com.gh", "jumia.ci"],
    "Nigerian Communications Commission": ["ncc.gov.ng"], "TETFund": ["tetfund.gov.ng"],
    "Nigerian Electricity Regulatory Commission": ["nerc.gov.ng"], "WAEC Nigeria": ["waecnigeria.org"],
    "Nigeria Deposit Insurance Corporation": ["ndic.gov.ng"], "FIRS": ["firs.gov.ng"],
    "Visa": ["visa.com.au", "visa.ca"], "Binance": ["binance.us"], "American Express": ["aexp.com"],
    "DPD": ["dpd.co.uk", "dpd.ie", "dpd.nl", "dpd.be", "dpd.ch"], "Sparkasse": ["sparkasse.de"],
    "Shopee": ["shopee.sg", "shopee.co.id", "shopee.co.th", "shopee.com.my", "shopee.ph", "shopee.vn",
               "shopee.com.br", "shopee.tw"],
    "Mercado Libre": ["mercadolibre.com.ar", "mercadolibre.com.mx", "mercadolibre.com.co", "mercadolivre.com.br"],
    "Steam": ["steamcommunity.com"], "An Post": ["anpost.ie"], "Nedbank": ["nedbank.com"],
    "Independent National Electoral Commission": ["inecnigeria.org"], "National Pension Commission": ["pencom.gov.ng"],
    "OPay": ["opayweb.com"], "9mobile": ["9mobile.com.ng"], "SportyBet": ["sportybet.com"],
    "Twitter": ["t.co"], "Telegram": ["t.me", "telegram.me"], "GTBank": ["gtcoplc.com"],
}
# Endings under which a country gives each bank or office its name, missing in the packaged suffix list
NOT_A_SITE = {"bank.in"}
# Only a bank or a public body can get a name under these
RESERVED = (".bank.in", ".gov.ng", ".gov.za", ".gov.gh", ".go.ke")
# Kinds of Wikidata entries that cannot be the company or body itself (instance of)
NOT_A_BODY = {"human", "group of elections", "general election", "election", "event", "building", "legal case",
              "taxon", "family name", "male given name", "female given name", "scholarly article"}
# Endings where anybody can take any name.  There a shared certificate alone is weak, see write()
OLD_ENDINGS = {"com", "net", "org", "bank", "coop"}        # and those of countries
# First words that many names share
GENERAL = {"bank", "banco", "national", "first", "central", "federal", "nigeria", "nigerian", "union", "united",
           "american", "british", "international", "general", "global", "royal", "commercial", "south", "development",
           "public", "corporate", "economic", "securities", "independent", "west", "joint", "industrial", "groupe",
           "standard", "access", "premium", "best", "home", "free", "blue", "just", "swiss", "china", "korea", "saudi",
           "israel", "cyprus", "emirates", "kenya", "ghana", "african", "caixa", "unity", "capital", "green", "delta"}
# Read by hand after the look-up: in Wikidata as a site of the company, but something else
NOT_THE_COMPANY = {"chinapost.com.cn": "the newspaper of China Post", "turna.com": "another travel site",
                   "tianxun.com": "another travel site", "opaybank.com": "does not exist",
                   "compactpowerrents.com": "another firm", "fabsecurities-ex.com": "does not exist",
                   "bam.com.gt": "a bank of its own", "attvip.mx": "a campaign, on a list of phishing",
                   "mediamart.vn": "another firm", "weui.io": "a tool for programmers"}
# On certificates of their company, but customers put their own things there
FOR_CUSTOMERS = {"oraclecloud.com", "oraclecloud.eu", "netlifyglobalcdn.com", "baidubce.com", "baidupcs.com",
                 "baiducontent.com", "alipay-cloud.com", "ionoscloud.com"}
# The company's, but people have pages, files or invitations of their own under many names
# there, and no list says where.  Unconfirmed, so that such a page never counts as the company's.
WITH_USER_PAGES = {"free.fr", "qq.com", "naver.com", "baidu.com", "mail.ru", "yandex.com", "t-online.de", "line.me",
                   "figma.com", "netlify.com",       # older sites of customers are NAME.netlify.com
                   "chatgpt.com", "hubspot.com", "vinted.com", "kakao.com", "olx.com.br", "snapchat.com"}
PARKING = ("sedoparking", "parkingcrew", "bodis", "above.com", "dan.com", "afternic", "namefind", "parklogic",
           "uniregistrymarket", "hugedomains", "undeveloped", "expired", "parking", "domaincontrol-expired")


def candidates() -> list[dict]:
    rows = []
    for line in CANDIDATES.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, entity, also, ordinary, left_out = (line.split("|") + ["", ""])[:5]
            rows.append({"name": name, "entity": entity, "also": [part for part in also.split(";") if part],
                         "exact_case": ordinary == "x", "left_out": left_out})
    return rows


def ask(query: str) -> list[dict]:
    request = urllib.request.Request(SERVICE + urllib.parse.urlencode({"query": query, "format": "json"}),
                                     headers={"User-Agent": "url-dataset-builder"})

    def read() -> list[dict]:
        with urllib.request.urlopen(request, timeout=90) as response:
            return json.load(response)["results"]["bindings"]
    found = v2._retry(read)
    time.sleep(2)
    return [{name: value["value"] for name, value in row.items()} for row in found]


def official_sites(entities: list[str]) -> dict[str, dict]:
    """{entity: label, description, country, whether it ended, official websites}"""
    found: dict[str, dict] = {}
    for start in range(0, len(entities), 80):
        wanted = " ".join(f"wd:{entity}" for entity in entities[start:start + 80])
        for row in ask(f"""SELECT ?i ?url ?label ?about ?country ?gone WHERE {{ VALUES ?i {{ {wanted} }}
            ?i p:P856 ?st . ?st ps:P856 ?url ; wikibase:rank ?rank . FILTER(?rank != wikibase:DeprecatedRank)
            FILTER NOT EXISTS {{ ?st pq:P582 ?end }}
            OPTIONAL {{ ?i rdfs:label ?label FILTER(lang(?label) = "en") }}
            OPTIONAL {{ ?i schema:description ?about FILTER(lang(?about) = "en") }}
            OPTIONAL {{ ?i wdt:P17/wdt:P297 ?country }} OPTIONAL {{ ?i wdt:P576 ?gone }} }}"""):
            entry = found.setdefault(row["i"].rsplit("/", 1)[1], {
                "label": row.get("label", ""), "description": row.get("about", ""),
                "country": row.get("country", ""), "gone": row.get("gone", "")[:10], "urls": set()})
            entry["urls"].add(row["url"])
    return found


def types_of(entities: list[str]) -> dict[str, list[str]]:
    """What each entity is an instance of."""
    found: dict[str, list[str]] = {}
    for start in range(0, len(entities), 100):
        wanted = " ".join(f"wd:{entity}" for entity in entities[start:start + 100])
        for row in ask(f"""SELECT ?i ?label WHERE {{ VALUES ?i {{ {wanted} }} ?i wdt:P31 ?type .
            ?type rdfs:label ?label FILTER(lang(?label) = "en") }}"""):
            found.setdefault(row["i"].rsplit("/", 1)[1], []).append(row["label"])
    return found


def site_of(url: str) -> str | None:
    """The registered domain of an official website, or None if other people's pages are there as well."""
    host = everyday._host(url)
    if not host or host.endswith(".onion") or is_user_page(url, host):
        return None
    domain = v2.registered_domain(host)
    return ".".join(host.split(".")[-3:]) if domain in NOT_A_SITE else domain


def letters(text: str) -> str:
    plain = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]", "", plain.lower())


def certificate(domain: str) -> dict:
    """Owner and names on the certificate of the site.  Nothing is asked of the site itself."""
    context, answer = ssl.create_default_context(), {}
    for host in (domain, f"www.{domain}"):
        try:
            with socket.create_connection((host, 443), timeout=10) as link:
                with context.wrap_socket(link, server_hostname=host) as secure:
                    found = secure.getpeercert()
        except (OSError, ValueError) as exc:
            answer.setdefault("error", type(exc).__name__)
            continue
        owner = {key: value for part in found["subject"] for key, value in part}.get("organizationName", "")
        names = sorted({v2.registered_domain(name.removeprefix("*.")) for kind, name in found["subjectAltName"]
                        if kind == "DNS"})
        answer = {"owner": owner, "names": names}
        if owner:
            break
    return answer


def name_servers(domain: str) -> list[str]:
    import dns.exception
    import dns.resolver
    try:
        return sorted(str(item.target).rstrip(".").lower() for item in dns.resolver.resolve(domain, "NS", lifetime=10))
    except dns.exception.DNSException:
        return []


def look_up() -> None:
    """Everything that the file does not have yet.  What it has stays as it is."""
    old = json.loads(EVIDENCE.read_text(encoding="utf-8")) if EVIDENCE.exists() else {"companies": {}, "domains": {}}
    today = date.today().isoformat()
    rows = [row for row in candidates() if row["name"] not in old["companies"]]
    entities = official_sites([row["entity"] for row in rows if row["entity"] != "-"])
    companies: dict[str, dict] = dict(old["companies"])
    for row in rows:
        entry = entities.get(row["entity"], {"urls": set()})
        sites = {site_of(url) for url in entry["urls"]} - {None}
        left_out = {site: row["left_out"] for site in sites if site in row["left_out"]}
        companies[row["name"]] = {
            "entity": row["entity"], **{key: entry.get(key, "") for key in ("label", "description", "country", "gone")},
            "from_wikidata": sorted(sites - set(left_out)), "left_out": left_out, "to_check": []}
    for name, domains in CHECK_BY_CERTIFICATE.items():
        entry = companies.setdefault(name, {"entity": "", "from_wikidata": [], "to_check": []})
        entry["to_check"] = sorted(set(domains) - set(entry["from_wikidata"]))
    asked = [entry["entity"] for entry in companies.values() if entry["entity"].startswith("Q") and "types" not in entry]
    kinds = types_of(asked)
    for entry in companies.values():
        if entry["entity"] in asked:
            entry["types"] = sorted(set(kinds.get(entry["entity"], [])))
    everything = sorted({site for entry in companies.values() for site in entry["from_wikidata"] + entry["to_check"]})
    domains = [domain for domain in everything if domain not in old["domains"]]
    linked = everyday.majestic_domains()
    bad = listed_as_bad() - everyday.majestic_domains(100_000)
    safe = [domain for domain in domains if domain not in bad]
    print(f"{len(companies)} companies, {len(domains)} domains, {len(domains) - len(safe)} on a list of phishing", flush=True)
    with ThreadPoolExecutor(8) as pool:
        found = dict(zip(safe, pool.map(certificate, safe)))
        servers = dict(zip(safe, pool.map(name_servers, safe)))
    report = {"about": "Where each domain in backend/link_rules/companies_more.json comes from. Made by "
                       "scripts/company_evidence.py. Site names only.",
              "looked_up": today, "service": "https://query.wikidata.org/sparql", "companies": companies,
              "domains": old["domains"] | {domain: {"listed_as_phishing": domain in bad, "in_majestic_million": domain in linked,
                                   **found.get(domain, {}), "name_servers": servers.get(domain, [])}
                          for domain in domains}}
    EVIDENCE.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# The list for the app
# ---------------------------------------------------------------------------

def names_company(owner: str, names: list[str]) -> bool:
    """True if the owner on a certificate is the company: its name, or the first word of it if that says enough."""
    owner = letters(owner)
    words = {letters(name) for name in names} | {letters(name.split()[0]) for name in names}
    return any(len(word) >= 4 and word not in GENERAL and word in owner for word in words)


def kind_of(domain: str, facts: dict, names: list[str], from_wikidata: bool) -> str | None:
    """The kind of evidence, or None if there is not enough.  See the top."""
    if facts["listed_as_phishing"] or any(sign in server for server in facts["name_servers"] for sign in PARKING):
        return None
    if names_company(facts.get("owner", ""), names):
        return "certificate"
    wrong = facts.get("error") == "SSLCertVerificationError"
    speaks = facts["in_majestic_million"] or domain.endswith(RESERVED) or (
        facts["cited_in_wikipedia"] and "error" not in facts)
    return "wikidata" if from_wikidata and speaks and not (wrong and not facts["in_majestic_million"]) else None


def write() -> None:
    if OUTPUT.exists():
        raise SystemExit(f"{OUTPUT.name} exists already.")
    report, today = json.loads(EVIDENCE.read_text(encoding="utf-8")), date.today().isoformat()
    listed = {company["name"]: company for company in json.loads(LISTED.read_text(encoding="utf-8"))["companies"]}
    details = {row["name"]: row for row in candidates()}
    wrong = [name for name, entry in report["companies"].items() if NOT_A_BODY.intersection(entry.get("types", ()))
             and not set(entry["types"]) - NOT_A_BODY]
    if wrong:
        raise SystemExit(f"The Wikidata entry is not the company: {', '.join(wrong)}")
    companies, cited, linked = [], everyday.cited_domains(), everyday.majestic_domains()
    for name, entry in report["companies"].items():
        old, row = listed.get(name, {}), details.get(name, {})
        also = old.get("also") or row.get("also", [])
        names, confirmed, unconfirmed = [name, *also], {}, []
        for domain in entry["from_wikidata"] + entry["to_check"]:
            if domain in old.get("domains", {}):
                continue
            facts = report["domains"][domain]
            facts["cited_in_wikipedia"] = domain in cited
            kind = kind_of(domain, facts, names, domain in entry["from_wikidata"])
            if domain in WITH_USER_PAGES:
                kind = None
            if domain in NOT_THE_COMPANY or (entry.get("gone") and kind != "certificate"):
                continue
            if kind:
                confirmed[domain] = f"{kind} {report['looked_up']}"
            elif domain not in old.get("unconfirmed", []):
                unconfirmed.append(domain)
            if kind == "certificate":
                spoken = {letters(part) for part in names if len(letters(part)) >= 5}
                for other in map(str.lower, facts["names"]):
                    label = letters(other.partition(".")[0])
                    if other not in FOR_CUSTOMERS and any(
                            label.startswith(part) or label.endswith(part) for part in spoken):
                        ending = other.rpartition(".")[2]
                        if len(ending) > 2 and ending not in OLD_ENDINGS and other not in linked:
                            unconfirmed.append(other)
                        else:
                            confirmed.setdefault(other, f"shared_certificate {report['looked_up']}")
        confirmed = {domain: kind for domain, kind in confirmed.items() if domain not in old.get("domains", {})}
        if confirmed or (unconfirmed and not old):
            companies.append({
                "name": name, **({"also": also} if also else {}),
                **({"exact_case": True} if old.get("exact_case") or row.get("exact_case") else {}), "domains": confirmed,
                **({"unconfirmed": sorted(set(unconfirmed) - set(confirmed))} if set(unconfirmed) - set(confirmed) else {})})
    first = json.loads(LISTED.read_text(encoding="utf-8"))
    OUTPUT.parent.mkdir(exist_ok=True)
    data = {"about": "More names and addresses beside backend/message_checks/companies.json, with the same meaning. "
                     "A name that is in both lists has its other addresses here. Made by scripts/company_evidence.py; "
                     "the trail is in data/processed/company_evidence_2026-12-27.json.",
            "evidence": first["evidence"]}
    lines = ",\n".join("  " + json.dumps(company, ensure_ascii=False) for company in companies)
    OUTPUT.write_text(json.dumps(data, indent=1, ensure_ascii=False)[:-2] + ',\n "companies": [\n' + lines + "\n ]\n}\n",
                      encoding="utf-8")
    kinds = [kind.split()[0] for company in companies for kind in company["domains"].values()]
    print(f"{today}: {len(companies)} companies, {len(kinds)} domains", {kind: kinds.count(kind) for kind in set(kinds)},
          f"{sum(len(company.get('unconfirmed', [])) for company in companies)} unconfirmed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Find the evidence for the domains of more companies.")
    commands = {"look-up": look_up, "write": write}
    parser.add_argument("command", choices=commands)
    commands[parser.parse_args().command]()

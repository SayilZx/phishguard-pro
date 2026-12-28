"""
backend/message_checks/job_requests.py
======================================
Notices a job message that asks the reader to download, install, open or run
something.  Fake recruiters hide harmful software in "coding tests" and "meeting
apps".  Rules only, for English wording; no file or code is looked at.

Both halves are needed: words about a job (one clear phrase, or two weak ones),
and a request to run something.  A description of the work, such as "you will
build applications", is not a request.
"""

from __future__ import annotations

import re

from backend.message_checks.links import Message, is_under
from config.product import PRODUCT_NAME

WARNING = (
    "A job message asks you to download, install, open or run something. Fake recruiters use this "
    f"to put harmful software on a computer. {PRODUCT_NAME} does not scan the code or files."
)

_CLEAR_JOB_RE = re.compile(
    r"\b(?:recruit(?:er|ers|ing|ment)|hiring|interview(?:s|er|ing)?|vacanc(?:y|ies)|take-?home"
    r"|job (?:offer|opening|opportunity|application|description|position|role)"
    r"|(?:coding|programming|technical|skills?|developer) "
    r"(?:test|challenge|task|exercise|assignment|assessment|screening)"
    r"|talent (?:acquisition|partner|team))\b", re.I)
_WEAK_JOB_RE = re.compile(
    r"\b(?:role|position|developer|engineer|salary|freelance|contractor|cv|resume|r\u00e9sum\u00e9"
    r"|application|opportunity|candidate|assessment|onboarding|applicants?)\b", re.I)
_CODE_TEST_RE = re.compile(
    r"\b(?:take-?home|(?:coding|programming|technical|skills?|developer) "
    r"(?:test|challenge|task|exercise|assignment|assessment))\b", re.I)

# Written-out commands: no one types these by accident
_COMMAND_RE = re.compile(
    r"\bgit clone\b|\b(?:npm|yarn|pnpm|bun) (?:i|install|ci|start|run|dev)\b|\bnpx \w"
    r"|\bpip3? install\b|\bdocker(?:-| )(?:run|compose|pull)\b|\bbrew install\b|\bcargo run\b"
    r"|\b(?:python3?|node|bash|sh) [\w./-]{1,60}\.(?:py|m?js|sh)\b|\bchmod \+x\b"
    r"|\b(?:curl|wget|iwr|irm)\s+[\"']?(?:-{1,2}\w|https?:|[\w.-]{1,80}\.\w{1,20}/)"
    r"|\b(?:curl|wget|iwr|irm)\b[^\n]{0,200}\|\s*(?:sudo )?(?:ba|z)?sh\b"
    r"|\bpowershell(?:\.exe)?\s+-\w|\b(?:mshta|osascript|bitsadmin)\s"
    r"|\bInvoke-(?:Expression|WebRequest|RestMethod)\b"
    r"|\benabl(?:e|ing) (?:the )?(?:macros?|content|editing)\b", re.I)
_SHELL = r"(?:terminal|powershell|command (?:prompt|line)|run (?:box|dialog|window)|console|shell)"
# "Copy this line, press Windows+R and paste it"
_SHELL_REQUEST_RE = re.compile(
    rf"\b(?:paste|type|enter|run|execute)\b[^.!?\n]{{0,60}}\b{_SHELL}\b"
    rf"|\bopen (?:up )?(?:a |the |your )?(?:\w+ )?{_SHELL}\b(?! ?\d)"
    rf"|\b{_SHELL}\b[^\n]{{0,80}}\bpaste\b"
    r"|\bwin(?:dows)?(?: logo)?(?: key)? ?(?:\+|and|-) ?R\b", re.I)
_VERB = (r"(?:download|clone|fork|run|execute|launch|open|unzip|extract|start|set ?up"
         r"|check ?out|pull|compile|build)")
_THING = (r"(?:repo(?:sitory)?|project|code(?:base)?|app(?:lication)?|package|installer|software"
          r"|zip|archive|script|program|macros?|exe|dmg|extension|plug-?in|demo|dependencies"
          r"|client|tool|game|teams|zoom|webex|anydesk|teamviewer|rustdesk)")
_ASKED_THING_RE = re.compile(
    rf"\b(?P<verb>{_VERB})(?![ -](?:source|positions?|roles?|door|to))\b"
    rf"(?P<between>[^.!?\n]{{0,60}}?)\b{_THING}\b", re.I)
# Electricians and fitters install things too, so what is installed must be software
_INSTALL_RE = re.compile(
    r"\binstall\b(?:"
    r"[^.!?,;\n]{0,40}?\b(?:software|apps?|applications?|installer|extension|plug-?in|add-?on"
    r"|dependencies|requirements|sdk|cli|vpn|browser|zoom|webex|skype|discord|telegram|python"
    r"|docker|anydesk|teamviewer|rustdesk|(?-i:Teams|Slack|Node|Git|Chrome|Meet))\b"
    r"|(?: (?:the|this|our|following|attached|provided))+(?: (?:meeting|video|desktop|test|coding"
    r"|interview|latest))*"
    r" (?:client|tool|program|package|project|demo|game|repo(?:sitory)?|file|code|version)\b)", re.I)
_WORK_LOCALLY_RE = re.compile(
    r"\bget (?:it|this|the \w+|everything) (?:up and )?(?:running|working)\b"
    r"|\b(?:run\w*|work\w*|set ?up|start) [^.!?\n]{0,30}?"
    r"(?:\blocally\b|\bon your (?:own )?(?:machine|computer|laptop|mac|pc)\b)", re.I)
_FILE_RE = re.compile(
    r"\b[\w-]{1,80}\.(?:zip|rar|7z|exe|msi|dmg|pkg|apk|scr|iso|jar|bat|cmd|ps1|vbs|docm|xlsm"
    r"|tar\.gz|tgz)\b", re.I)
_REMOTE_TOOL_RE = re.compile(
    r"\b(?:anydesk|teamviewer|rustdesk|ultraviewer|screenconnect|chrome remote desktop"
    r"|quick assist)\b", re.I)

# "You will build ...", "experience running ...": the work, not a request
_DESCRIBES_RE = re.compile(
    r"\b(?:you(?:['\u2019]ll| will| would)|we|our \w+|they|who|responsib\w+|experience\w*|ability|able"
    r"|duties|skills?(?! (?:test|challenge|task|exercise|assessment))|help(?:ed|ing)?|knowledge)\b[^.!?\n]*$", re.I)
_ASKS_RE = re.compile(
    r"\b(?:please|need|have to|must|required?|ask\w*|should|want you|like you|could you|can you"
    r"|kindly|first|before)\b[^.!?\n]*$", re.I)
# "No coding test", "you do not need to install anything", but not "do not forget to install"
_DENIED_RE = re.compile(
    r"\b(?:no|not a|without(?! (?:any )?(?:further )?(?:delay|waiting|hesitation))(?: an?| any)?|no need to|(?:do|will|does) not (?:need|have) to"
    r"|(?:don|won|doesn)['\u2019]t (?:need|have) to|never|(?:do not|don['\u2019]t)"
    r"(?! (?:forget|hesitate|wait|delay|miss)))\s+(?:\w+\s+){0,2}$", re.I)
# "Download the application form (PDF)": a document that happens to be called application
_PAPER_RE = re.compile(r"\s+(?:form|letter|pack|guide|document|pdf)\b", re.I)
_DOCUMENT_RE = re.compile(r"\b(?:pdf|calendar|job description|form)\b", re.I)
# "Download the app guide and run it": no document after all
_NOT_PAPER_RE = re.compile(
    r"[^.!?\n]{0,60}?\b(?:zip(?! ?code)|exe|dmg|(?:and|then) (?:\w+ )?(?:run|execute|launch|install|start it))\b", re.I)

_CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")


def _is_request(text: str, start: int) -> bool:
    before = text[max(0, start - 80):start]
    if _DENIED_RE.search(before):
        return False
    return not _DESCRIBES_RE.search(before) or bool(_ASKS_RE.search(before))


def _is_about_a_job(text: str) -> bool:
    if _CLEAR_JOB_RE.search(text):
        return True
    return len({match.group(0).lower() for match in _WEAK_JOB_RE.finditer(text)}) >= 2


def _asks_to_run(message: Message) -> bool:
    text = message.text
    if _COMMAND_RE.search(text):
        return True
    for match in _ASKED_THING_RE.finditer(text):
        verb = match.group("verb").lower()
        # "build software" is a job; "build the project" is a request
        if verb in ("build", "compile", "start", "launch", "run", "open") and not re.search(
                r"\b(?:the|this|our|my|attached|following|provided)\b", match.group("between"), re.I):
            continue
        is_paper = _DOCUMENT_RE.search(match.group("between")) or _PAPER_RE.match(text, match.end())
        if is_paper and not _NOT_PAPER_RE.match(text, match.end()):
            continue
        if _is_request(text, match.start()):
            return True
    for pattern in (_SHELL_REQUEST_RE, _INSTALL_RE, _REMOTE_TOOL_RE, _FILE_RE):
        if any(_is_request(text, match.start()) for match in pattern.finditer(text)):
            return True
    has_code_test = any(not _DENIED_RE.search(text[max(0, match.start() - 40):match.start()])
                        for match in _CODE_TEST_RE.finditer(text))
    works_locally = any(
        _is_request(text, match.start()) for match in _WORK_LOCALLY_RE.finditer(text))
    for link in message.links:
        path = re.split(r"[?#]", link.url, maxsplit=1)[0]
        if _FILE_RE.search(path.rsplit("/", 1)[-1]) and path.count("/") > 2:
            return True
        # The address of a repository, not of a person or company
        is_repository = any(is_under(link.host, host) for host in _CODE_HOSTS) and re.search(
            r"(?:com|org)/[^/]+/[^/]+", path)
        if is_repository and (works_locally or has_code_test):
            return True
    return False


def asks_to_run_something(message: Message) -> bool:
    return _is_about_a_job(message.text) and _asks_to_run(message)

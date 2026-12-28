"""
scripts/link_rules_answers.py
=============================
What one version of the app says about links.  A helper of evaluate_link_rules_1_1.py, which
runs it twice: in the folder with version 1.0 and in this project.

    python scripts/link_rules_answers.py FOLDER QUESTIONS ANSWERS

FOLDER holds backend/ and config/ of the version.  QUESTIONS is a JSON file with

    details   the details file of the link model
    links     scored by the model, then judged
    made_up   [links, model scores, [medium_from, high_above]]: judged with these scores

ANSWERS gets one list for each part, with "refused" for a link that the API does not accept.
Both versions are asked in the same way, so any difference comes from their code.  Text only:
no link is opened or looked up.
"""

import json
import sys
from pathlib import Path


def main(folder: str, questions: str, answers: str) -> None:
    sys.path[0] = folder                    # not the folder of this file, which belongs to one version only
    from backend.api import reasons as wording
    from backend.api.schemas import ScanRequest
    from backend.link_rules import rules
    from backend.url_extractor.link_model import load_link_model
    from backend.url_extractor.link_notes import link_note
    from backend.url_extractor.url_risk import RiskCutoffs

    try:
        from backend.link_rules.before_at import readable
    except ImportError:                     # version 1.0
        readable = str
    if Path(rules.__file__).resolve().parents[2] != Path(folder).resolve():
        raise SystemExit("This is not the version that was asked for.")

    def is_accepted(link: str) -> bool:
        try:
            return ScanRequest(url=link).url == link
        except ValueError:
            return False

    def answer(link: str, judged) -> dict:
        """Everything that the API tells, and the facts behind it."""
        facts = {name: value for name, value in judged.facts._asdict().items() if value is not None}
        said = list(judged.why) if judged.verdict != "LOW_RISK" else []
        return {"score": judged.score, "model_score": judged.model_score, "verdict": judged.verdict,
                "rules": judged.rules, "why": judged.why, "facts": facts,
                "reasons": list(dict.fromkeys(said + wording.about_address(link, judged.facts.signs, bool(judged.facts.company)))),
                "note": link_note(link, judged.verdict, True)}

    asked = json.loads(Path(questions).read_text(encoding="utf-8"))
    accepted = [link for link in asked["links"] if is_accepted(link)]
    model = load_link_model(Path(asked["details"]))
    scores = model.scores([readable(link) for link in accepted]) if accepted else []
    known = dict(zip(accepted, map(answer, accepted, rules.judge(accepted, scores))))
    found = {"version": rules.RULES_VERSION, "links": [known.get(link, "refused") for link in asked["links"]], "made_up": []}
    for links, made_up, limits in asked["made_up"]:
        judged = rules.judge(links, made_up, limits=RiskCutoffs(*limits))
        found["made_up"].append([[one.score, one.rules, one.why] for one in judged])
    Path(answers).write_text(json.dumps(found), encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:])

"""
backend/api/combine.py
======================
Turns the results of all checks into one score.

The overall score is the highest score of the completed checks.  Every score is
already on the app's scale (MEDIUM_RISK from 0.40, HIGH_RISK above 0.70), so a
dangerous result is never averaged away by a calm one, and adding a check can
only keep or raise the result.

Warning rules and likeness to known attacks have no score of their own.  They
lift the overall score to a floor and never lower it.  All floors are here.
"""

from __future__ import annotations

from typing import Iterable, Optional

from backend.url_extractor.url_risk import MEDIUM_FROM

# Every floor is the start of MEDIUM_RISK: "be careful", and no more than that.
# None reaches HIGH_RISK, because each of these also happens with genuine messages
# and none has been measured on real mail.  Several together do not add up.
FLOORS: dict[str, float] = {
    # Hides where a link goes.  Some newsletters and partner links do it too.
    "link_text": MEDIUM_FROM,
    # Our list of company sites is not complete, so a real site can be missing.
    "claimed_company": MEDIUM_FROM,
    # Real coding tests ask for this as well.
    "run_request": MEDIUM_FROM,
    # A dangerous link could be among those that were not looked at.
    "unchecked_links": MEDIUM_FROM,
    # Any token owner can add a report, so one must not decide alone.
    "community_reports": MEDIUM_FROM,
    # Genuine messages use the same wording as the attacks that copy them.
    "attack_stories": MEDIUM_FROM,
}


def combine_scores(scores: Iterable[Optional[float]], raised_by: Iterable[str] = ()) -> float:
    """
    Args:
        scores:    Scores of the checks, None for a check without a result.
        raised_by: Names from FLOORS of the rules that found something.

    Raises:
        ValueError: If no check has a score.  Rules alone are no analysis.
    """
    completed = [score for score in scores if score is not None]
    if not completed:
        raise ValueError("No check was completed.")
    return round(max(completed + [FLOORS[name] for name in raised_by]), 4)

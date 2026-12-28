"""Source-linked WIPO decisions for offline evaluation, isolated from monitoring data."""
from dataclasses import asdict, dataclass

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from .detection import DETECTOR_VERSION, analyze_domain, canonical_brand, normalize_domain
from .incident_policy import BRAND_SIGNALS, INCIDENT_MIN_SCORE, should_create_incident
from .project_routes import Owner, Term
from .scoring import score_signals

router = APIRouter(prefix="/api/v1")


@dataclass(frozen=True)
class Decision:
    ref: str
    decided: str
    brand: str
    domain: str
    scope: str
    pattern: str
    summary: str
    url: str
    consent: bool = False


# Decision dates and historical names from the linked records. No current ownership claims.
DECISIONS = (
    Decision("DRO2026-0009", "2026-07-02", "Superbet", "superbetromania.ro", "Romania",
             "Country name",
             "The site displayed the Superbet mark, promoted betting and linked to third-party operators. The panel considered the use of Romania alongside the brand.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2026/dro2026-0009.pdf"),
    Decision("D2024-2048", "2024-07-08", "NetBet", "netbet-ro.com", "Romania",
             "Imitation website",
             "The decision describes a page offering casino services under a similar NetBet logo. The added RO country code suggested a connection to the Romanian service.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2024/d2024-2048.pdf"),
    Decision("DRO2020-0010", "2020-12-02", "LeoVegas", "leovegas.ro", "Romania",
             "Inactive domain",
             "The name matched the earlier LeoVegas mark. The panel considered the registration circumstances and lack of an active page when ordering transfer.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2020/dro2020-0010.html"),
    Decision("DRO2016-0013", "2017-03-17", "NetBet", "wwwnetbet.ro", "Romania",
             "Missing separator",
             "The name joined www directly to NetBet. The registrant agreed to transfer it. The panel did not decide whether the conduct amounted to bad faith.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2016/dro2016-0013.html", consent=True),
    Decision("DRO2016-0001", "2016-03-08", "888casino", "888casino.ro", "Romania",
             "Inactive domain",
             "The disputed Romanian domain was inactive. The panel weighed that fact alongside the trademark evidence and the circumstances of the registration.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2016/dro2016-0001.html"),
    Decision("D2026-2795", "2026-08-15", "Betano", "betanogames.com", "International",
             "Service name",
             "The name combined Betano with games. The panel found that the previous website offered services associated with the trademark, creating a likelihood of confusion.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2026/d2026-2795.pdf"),
    Decision("D2026-0665", "2026-04-12", "Betano", "betano-casino.org", "International",
             "Imitation website",
             "The website used the brand logo and presented itself as an official casino. The panel also considered the similarity to a domain the operator already owned.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2026/d2026-0665.pdf"),
    Decision("D2026-0594", "2026-04-06", "Betano", "betano-casino.com", "International",
             "Imitation website",
             "The website displayed Betano branding alongside a Canadian promotion. The panel considered how visitors could mistake it for a site operated by the brand.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2026/d2026-0594.pdf"),
    Decision("DCO2024-0094", "2025-02-04", "Betano", "betano-colombia.co", "International",
             "Country name",
             "The page copied the operator's branding and claimed to be its official Colombian site. The decision records that the content was removed before the ruling.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2024/dco2024-0094.pdf"),
    Decision("D2024-4165", "2024-11-21", "Betano", "betano-de.com", "International",
             "Country code",
             "The domain paired the mark with DE. The decision describes a page showing the Betano logo and material about the operator.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2024/d2024-4165.pdf"),
    Decision("D2023-5368", "2024-02-10", "Betano", "bettano.net", "International",
             "Spelling variant",
             "An extra letter distinguished the domain from Betano. The complainant documented a page that copied its logo and visual design.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2023/d2023-5368.pdf"),
    Decision("D2023-0109", "2023-02-22", "Betano", "betano-pt.com", "International",
             "Country code",
             "The name combined Betano and PT. The panel concluded that a website using the trademark attempted to impersonate the operator.",
             "https://www.wipo.int/amc/en/domains/decisions/pdf/2023/d2023-0109.pdf"),
)


class Replay(BaseModel):
    model_config = ConfigDict(extra="forbid")
    keywords: list[Term] = Field(default_factory=list, max_length=30)


def evaluate(case: Decision, keywords: list[str]):
    # Treat the historical name as outside the brand's scope at the time of the dispute.
    # Neither the outcome nor the summary is available to the scoring function.
    signals = analyze_domain(*normalize_domain(case.domain), case.brand, [], keywords=keywords)
    result = score_signals(signals)
    if should_create_incident(canonical_brand(case.brand), signals, result.score):
        action = "alert"
    elif any(s.name in BRAND_SIGNALS or s.name == "possible_brand_fragment" for s in signals):
        action = "review"
    else:
        action = "miss"
    return {"score": result.score, "action": action,
            "reasons": [{"points": round(s.value * s.weight, 1), "text": s.explanation} for s in signals]}


@router.post("/published-cases")
def replay(payload: Replay, owner: Owner):
    """The input is restricted to review terms. No project, job, network or evidence writes."""
    terms = list(dict.fromkeys(term.lower() for term in payload.keywords))
    return {"version": DETECTOR_VERSION, "threshold": INCIDENT_MIN_SCORE, "keywords": terms,
            "cases": [dict(asdict(case), baseline=evaluate(case, []), replay=evaluate(case, terms))
                      for case in DECISIONS]}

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
    Decision("DRO2011-0010", "2011-11-17", "LEGO", "jucarii-lego.ro", "Romania",
             "Product term", "The domain pairs the Romanian word for toys with the mark, separated by a hyphen.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2011/dro2011-0010.html"),
    Decision("DRO2012-0008", "2012-12-24", "LEGO", "legoschool.ro", "Romania",
             "Service name", "One of two names in the decision combines the mark with the word school.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2012/dro2012-0008.html"),
    Decision("DRO2014-0003", "2014-06-23", "Opel", "myopel.ro", "Romania",
             "Account prefix", "The domain adds a personal prefix to the automotive mark.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2014/dro2014-0003.html"),
    Decision("DRO2019-0016", "2020-01-29", "Skoda", "myskoda.ro", "Romania",
             "Account prefix", "The name joins the word my and the vehicle brand in a single label.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2019/dro2019-0016.html"),
    Decision("DRO2019-0017", "2020-02-23", "Skoda", "my-skoda.ro", "Romania",
             "Hyphenated prefix", "This separate decision concerns the hyphenated version of the account-style name.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2019/dro2019-0017.html"),
    Decision("D2020-1985", "2020-09-17", "Barclays", "barclaysbank.com", "International",
             "Sector term", "The disputed name combines a financial brand and the word bank.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2020/d2020-1985.html"),
    Decision("D2015-1920", "2015-12-22", "PayPal", "investpaypal.com", "International",
             "Action prefix", "The domain places an investment-related verb before the payment brand.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2015/d2015-1920.html"),
    Decision("D2014-0281", "2014-04-23", "IKEA", "ikeadeliveryoptions.com", "International",
             "Delivery service", "Two words following the mark suggest a delivery service.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2014/d2014-0281.html"),
    Decision("D2017-1727", "2017-10-20", "DHL", "chuyenphatnhanhquoctedhl.com", "International",
             "Service prefix", "A long prefix precedes the three-letter delivery brand.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2017/d2017-1727.html"),
    Decision("D2014-0838", "2014-08-08", "IKEA", "ikea365.com", "International",
             "Numeric suffix", "The mark is followed by three digits.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2014/d2014-0838.html"),
    Decision("D2021-2222", "2021-09-03", "E.Leclerc", "e-leclerc-france.com", "International",
             "Country name", "One of two domains in this decision appends a country to the retail brand.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2021/d2021-2222.html"),
    Decision("D2013-1156", "2013-08-15", "IKEA", "ikea-web-shop.com", "International",
             "Storefront", "Two hyphenated words suggest a shopping site for the brand.",
             "https://www.wipo.int/amc/en/domains/decisions/text/2013/d2013-1156.html"),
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

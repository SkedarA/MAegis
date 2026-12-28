"""Market cues affect review order. They do not establish location or abuse."""
import re
import unicodedata

MARKETS = """GLOBAL AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ
BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ
DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY
HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY
MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY
QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ
TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ
VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW""".split()


def market_code(value):
    code = value.strip().upper()
    if code == "UK":
        return "GB"
    if code not in MARKETS:
        raise ValueError("Select Global or a valid two-letter country code")
    return code


# Country names and distinctive currency tokens. Languages alone do not locate users.
PLACES = {
    "RO": "romania romanesc romanesti lei ron", "GB": "britain british england scotland wales gbp uk",
    "US": "usa american usd", "CA": "canada canadian cad", "IE": "ireland irish",
    "DE": "deutschland germany", "AT": "osterreich austria", "CH": "schweiz suisse switzerland chf",
    "FR": "france", "ES": "espana spain", "PT": "portugal", "IT": "italia italy",
    "NL": "nederland netherlands", "PL": "polska poland pln", "BR": "brasil brazil brl",
    "TR": "turkiye turkey", "MX": "mexico mxn", "AU": "australia aud", "IN": "india inr",
}
LANGUAGES = {
    "RO": "autentificare verificare parola retragere inregistrare depunere castig rotiri gratuite pariuri pacanele",
    "GB": "withdrawal deposit password verification freespins freebets",
    "FR": "connexion retrait depot inscription gratuit gratuits",
    "DE": "anmelden passwort auszahlung einzahlung freispiele",
    "ES": "acceso contrasena retiro deposito gratis registro",
    "PT": "entrar senha saque deposito rodadas gratis cadastro",
    "IT": "accedi prelievo deposito registrazione gratis",
    "PL": "logowanie wyplata rejestracja darmowe",
    "NL": "inloggen wachtwoord uitbetaling storting",
    "TR": "giris sifre kayit ucretsiz",
}
ALIASES = {"BR": "PT", "MX": "ES", "AR": "ES", "AT": "DE", "MD": "RO",
           "US": "GB", "IE": "GB", "AU": "GB", "NZ": "GB"}
CUES = {
    "Promotion": "bonus promo promotion giveaway cashback freespins freebets freebet jackpot free spins rotiri gratuite castig gratis gratuit gratuits rodadas freispiele darmowe ucretsiz",
    "Account access": "login account signin password verify verification withdrawal deposit autentificare parola retragere depunere verificare inregistrare connexion retrait anmelden passwort auszahlung contrasena acceso retiro saque senha accedi prelievo logowanie wyplata inloggen wachtwoord giris sifre",
    "Affiliate language": "affiliate affiliates afiliat afiliere afiliados refer referral partner partners partener",
    "Editorial language": "review reviews recenzie recenzii comparison comparatie news stiri guide ghid avis recensione",
    "App download": "apk download descarca descarcare instalar telecharger herunterladen",
}
FEEDS = {"phishing_database", "phishing_army", "cert_polska", "phishtank"}


def words(text):
    folded = unicodedata.normalize("NFKD", text.lower())
    return set(re.findall(r"[a-z0-9]+", "".join(c for c in folded if not unicodedata.combining(c))))


def market_keywords(brand):
    code = brand.project.market
    return list(brand.keywords or []) + LANGUAGES.get(ALIASES.get(code, code), "").split()


def operator_context(title, target):
    """Retain role labels only. Require a prominent brand and independent operator cues."""
    tokens = words(title[:1000])
    leading = re.findall(r"[a-z0-9]+", title[:150].lower())[:3]
    if target not in leading or len(target) < 4:
        return []
    roles = []
    if tokens.intersection({"official", "oficial", "officiel", "ufficiale", "offizielle", "resmi"}):
        roles.append("Official claim")
    if tokens.intersection({"casino", "cazino", "betting", "sportsbook", "pariuri", "slots", "apostas", "apuestas", "bahis"}):
        roles.append("Gaming service")
    if tokens.intersection({"signup", "register", "inscriere", "cadastro", "join", "registrazione", "registrar", "kayit"}):
        roles.append("Registration")
    if tokens.intersection({"online", "live", "play", "joaca", "jogar", "juega"}):
        roles.append("Online play")
    return roles


def operator_action(context, target):
    roles = context.get("roles")
    cues = context.get("cues")
    if (not isinstance(roles, list) or "Gaming service" not in roles or not isinstance(cues, list)
            or "Editorial language" in cues or "Affiliate language" in cues):
        return None
    for role in ("Official claim", "Registration", "Online play"):
        if role in roles and (role != "Online play" or len(target) >= 5):
            return role
    return None


def title_context(title):
    """Keep only rule labels and market codes, never raw page text."""
    tokens = words(title[:1000])
    return {"cues": [k for k, v in CUES.items() if tokens.intersection(v.split())],
            "markets": [k for k, v in PLACES.items() if tokens.intersection(v.split())],
            "languages": [k for k, v in LANGUAGES.items() if tokens.intersection(v.split())]}


def review_context(project, domain, sources, titles):
    code = project.market
    cc = "uk" if code == "GB" else code.lower()
    tags, notes = [], []
    host = title_context(domain.rsplit(".", 1)[0])
    contexts = [host, *titles]
    if code != "GLOBAL":
        if domain.endswith("." + cc):
            notes.append(f"Hostname ends in .{cc}")
        if any(code in ctx.get("markets", []) for ctx in contexts):
            notes.append("A country or currency term matches this market")
        if notes:
            tags.append("Market match")
        language = ALIASES.get(code, code)
        if any(language in ctx.get("languages", []) for ctx in contexts):
            tags.append("Local wording")
            notes.append("Vocabulary matches this market's language rules")
    if domain in (project.affiliates or []):
        tags.append("Known affiliate")
        notes.append("Exact hostname listed as an affiliate in this project. Threat checks still apply.")
    cues = {key for key in CUES if any(key in ctx.get("cues", []) for ctx in contexts)}
    if "Promotion" in cues and cues.intersection({"Account access", "App download"}):
        tags.append("Promotion with action")
        notes.append("An offer appears alongside account or download language. Verify the destination and brand relationship.")
    tags.extend(key for key in CUES if key in cues)
    families = {"urlscan" if s.startswith("urlscan") else "threat lists" if s in FEEDS else
                "domain records" if s in {"certificate_transparency", "newly_detected", "daily_ct", "live_ct", "hosted_ct"} else s
                for s in sources if s not in {"local_import", "saved_domains"}}
    if len(families) > 1:
        tags.append("Multiple sources")
        notes.append("Reported across " + ", ".join(sorted(families)) + ". Sources may overlap.")
    if sources & FEEDS:
        tags.append("Threat list")
    return {"tags": tags, "notes": notes}

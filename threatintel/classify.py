"""Relevance filtering and category tagging.

The keyword classifier is deterministic, instant and needs no model, so the
news feed keeps flowing even when the local LLM is switched off or busy. When
the LLM is available it is consulted for the articles the keyword rules are
unsure about (see pipeline.refine_with_llm).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Article

CATEGORIES = [
    "Vulnerability",
    "Breach",
    "Threat Actor",
    "Malware",
    "Security Research",
    "Industry News",
    "Market Impact",
    "AI",
    "Technology",
    "Policy & Law",
]
DEFAULT_CATEGORY = "Security News"


def _rules(*pairs: tuple[str, float]) -> list[tuple[re.Pattern[str], float]]:
    return [(re.compile(pattern, re.IGNORECASE), weight) for pattern, weight in pairs]


_CATEGORY_RULES: dict[str, list[tuple[re.Pattern[str], float]]] = {
    "Vulnerability": _rules(
        (r"\bCVE-\d{4}-\d{4,7}\b", 3.0),
        (r"\bzero[- ]days?\b|\b0-?days?\b", 3.0),
        (r"\bvulnerabilit(y|ies)\b", 2.5),
        (r"\b(security )?(flaw|bug)s?\b", 1.5),
        (r"\bpatch(es|ed|ing)?\b|\bhotfix\b|\bsecurity updates?\b|patch tuesday", 2.0),
        (r"\bexploit(s|ed|ing|ation|able)?\b", 2.0),
        (r"remote code execution|\bRCE\b|privilege escalation|auth(entication)? bypass|"
         r"sql injection|command injection|path traversal|buffer overflow|use-after-free|"
         r"deserializ|\bXSS\b|\bSSRF\b|memory corruption", 2.5),
        (r"\bCVSS\b|security (advisory|advisories|bulletin)|known exploited", 2.0),
        (r"proof[- ]of[- ]concept|\bPoC\b", 1.5),
    ),
    "Breach": _rules(
        (r"\bdata breach(es)?\b|\bbreach(ed|es)?\b", 3.0),
        (r"\b(data|records|credentials|information) (was |were )?(leak(ed)?|stolen|exposed|exfiltrated)\b", 2.5),
        (r"\bleak(s|ed)?\b|\bexpos(ed|es|ure)\b", 1.5),
        (r"\bhack(ed)?\b|\bcompromis(ed|e)\b|\bintrusion\b|unauthori[sz]ed access", 1.5),
        (r"\b(customers?|patients?|users?|employees?|people|individuals)\b.{0,40}\b(affected|impacted|notif)", 2.0),
        (r"\bcyber ?attack\b|\bextort(ion|ed)?\b|\bstolen\b|\bincident\b", 1.5),
        (r"\b\d[\d.,]*\s?(million|billion|k)\b.{0,30}\b(records|accounts|users|customers|people)\b", 2.0),
    ),
    "Threat Actor": _rules(
        (r"\bransomware\b", 2.5),
        (r"\bAPT[- ]?\d+\b|\bnation[- ]state\b|\bstate[- ](sponsored|backed|linked|aligned)\b", 3.0),
        (r"\bthreat (actor|group)s?\b|\bhacking (group|crew)\b|\bcyber ?(crime|criminal)s?\b|\bgang\b", 2.5),
        (r"\b(espionage|cyberespionage|campaign|intrusion set|hacktivis[tm]s?)\b", 2.0),
        (r"\b(Lazarus|Kimsuky|Sandworm|Fancy Bear|Cozy Bear|Volt Typhoon|Salt Typhoon|Silk Typhoon|"
         r"Scattered Spider|ShinyHunters|LockBit|Cl0p|Clop|Akira|Qilin|BlackCat|ALPHV|Black Basta|"
         r"Play ransomware|RansomHub|Medusa|Turla|MuddyWater|Charming Kitten|FIN\d+|UNC\d+|TA\d{3,4}|"
         r"Storm-\d+|Midnight Blizzard|Lapsus\$?)\b", 3.0),
        (r"\b(Chinese|Russian|North Korean|Iranian|China|Russia|DPRK|Iran)[- ](linked|backed|nexus|based)?\s?"
         r"(hackers?|actors?|group|spies|APT)\b", 2.5),
        (r"\bphishing\b|\bsocial engineering\b|\bvishing\b|\bsmishing\b|\bbotnets?\b|\bDDoS\b", 1.5),
        (r"\baffiliates?\b|\binitial access brokers?\b|\bdata leak site\b", 1.5),
    ),
    "Malware": _rules(
        (r"\bmalware\b|\bmalicious (package|extension|app|code|npm|pypi)", 2.5),
        (r"\b(trojan|backdoor|infostealer|stealer|loader|dropper|rootkit|bootkit|wiper|worm|spyware|"
         r"keylogger|cryptominer|\bRAT\b|web ?shell|ransomware strain)s?\b", 2.5),
        (r"\b(command[- ]and[- ]control|\bC2\b|payload|obfuscat|implant)\b", 1.5),
        (r"\bbotnets?\b", 2.0),
        (r"\b(npm|PyPI|Chrome Web Store|VS ?Code Marketplace|Play Store)\b.{0,60}\bmalicious\b", 2.0),
    ),
    "Security Research": _rules(
        (r"\bresearchers?\b.{0,40}\b(found|discover|uncover|detail|demonstrat|reveal|disclos|warn)", 2.5),
        (r"\b(technical|deep[- ]dive|in-depth) (analysis|write-?up|look)\b|\breverse[- ]engineer", 2.5),
        (r"\bnew (attack|technique|method|side[- ]channel|class of)\b|\battack technique\b", 2.5),
        (r"\b(Black Hat|DEF CON|Pwn2Own|bug bounty|responsible disclosure|whitepaper)\b", 2.0),
        (r"\b(analysis|research|study|report) (shows|finds|reveals)\b|\bthreat report\b", 1.5),
        (r"\b(detection|hunting) (rule|quer)|\bMITRE ATT&CK\b|\bIOCs?\b|indicators of compromise", 1.5),
    ),
    "Industry News": _rules(
        (r"\bacquir(e|es|ed|ing)\b|\bacquisition\b|\bmerger\b|\bto buy\b|\bbuys\b|\btakeover\b", 3.0),
        (r"\brais(es|ed)\b.{0,25}\$|\bfunding (round)?\b|\bSeries [A-F]\b|\bseed round\b|\bvaluation\b", 3.0),
        (r"\b(launch(es|ed)?|unveils?|announces?|introduces?|rolls? out|general availability)\b", 1.0),
        (r"\bpartner(ship|s with)\b|\bappoints?\b|\bnames? new (CEO|CISO)\b|\bCEO\b|\blayoffs?\b", 1.5),
        (r"\bstartup\b|\bemerges from stealth\b|\bunicorn\b", 2.0),
    ),
    "Market Impact": _rules(
        (r"\b(shares|stock)\b.{0,40}\b(fell|fall|drop|slid|slump|plung|tumbl|rose|jump|surg|soar|ralli)", 3.5),
        (r"\b(earnings|quarterly results|revenue|guidance|forecast|fiscal (year|quarter)|Q[1-4] (results|earnings))\b", 2.5),
        (r"\bIPO\b|\bgoes public\b|\bmarket cap\b|\binvestors?\b|\bshareholders?\b|\bWall Street\b|\bNasdaq\b|\bNYSE\b", 2.5),
        (r"\b8-K\b|\bSEC (filing|disclosure|charges|rule)|\bmaterial (cyber ?security )?incident\b", 3.0),
        (r"\b(fined|fine of|penalty|settlement|settles|class[- ]action|lawsuit|sues?)\b", 2.0),
        (r"\b(supply chain disruption|operations (halted|disrupted)|production (halted|stopped)|outage)\b", 2.0),
        (r"\$\s?\d[\d.,]*\s?(million|billion|bn|m)\b", 1.0),
    ),
    "AI": _rules(
        (r"\bA\.?I\.?\b|\bartificial intelligence\b", 2.5),
        (r"\bLLMs?\b|\blarge language models?\b|\bgenerative\b|\bgen ?AI\b|\bagentic\b|\bAI agents?\b", 3.0),
        (r"\b(ChatGPT|OpenAI|Anthropic|Claude|Gemini|Copilot|DeepSeek|Llama|Mistral|Hugging Face)\b", 2.0),
        (r"\bprompt injection\b|\bjailbreak(s|ing)?\b|\bmodel (poisoning|theft)\b|\bdeepfakes?\b|\bMCP server", 3.0),
        (r"\bmachine learning\b|\bneural\b", 1.5),
    ),
    "Technology": _rules(
        (r"\bquantum\b|\bpost[- ]quantum\b|\bPQC\b", 3.0),
        (r"\bpasskeys?\b|\bpasswordless\b|\bzero trust\b|\bconfidential computing\b|\bmemory[- ]safe", 2.5),
        (r"\b(encryption|end-to-end|E2EE|TLS|certificate)s?\b", 1.5),
        (r"\b(new|adds?|introduc\w+|rolling out|launch\w*)\b.{0,40}\b(feature|protection|defen[cs]e|capabilit|tool)", 2.0),
        (r"\b(Windows|Android|iOS|macOS|Chrome|Firefox|Linux|Kubernetes)\b.{0,40}\b(update|release|feature|version)", 1.5),
        (r"\bopen[- ]source (tool|project|framework)\b|\breleases? (new )?tool\b", 1.5),
    ),
    "Policy & Law": _rules(
        (r"\b(arrest(ed|s)?|indict(ed|ment)|charged|sentenced|pleads? guilty|extradit\w+|convicted)\b", 3.0),
        (r"\b(sanction(s|ed)?|takedown|seiz(ed|ure)|law enforcement|Europol|Interpol|FBI|DOJ|Justice Department)\b", 2.0),
        (r"\b(legislation|bill|executive order|regulat(ion|or|ory)|directive|mandate|compliance)\b", 2.0),
        (r"\b(GDPR|HIPAA|NIS2|DORA|CMMC|FedRAMP|CIRCIA|FTC|ICO|Cyber Resilience Act)\b", 2.5),
        (r"\b(Congress|Senate|White House|Parliament|European Commission)\b", 1.5),
    ),
}

# Evidence that an item is about security at all (used by the strict filter).
_SECURITY_TERMS = re.compile(
    r"\b(cyber\w*|security|infosec|hack\w*|attack\w*|threat\w*|malware|ransomware|phishing|"
    r"vulnerab\w+|exploit\w*|breach\w*|CVE-\d{4}-\d+|zero[- ]day|spyware|botnet|backdoor|"
    r"encrypt\w+|credential\w*|password\w*|authentication|fraud|scam\w*|privacy|surveillance|"
    r"espionage|patch\w*|firewall|VPN|DDoS|leak\w*|stolen|intrusion)\b",
    re.IGNORECASE,
)

# Promotional or non-news items that should never reach the channel.
_EXCLUDE_TITLE = re.compile(
    r"\bwebinar\b|\[sponsored\]|\bsponsored\b|\bgiveaway\b|\bcoupon\b|\bpromo code\b|"
    r"\b\d{1,2}% off\b|\bdeals?:|\bblack friday\b|\bcyber monday\b|\bprime day\b|"
    r"\bhow to watch\b|\bbest vpn\b|\blifetime (license|subscription)\b|\bregister now\b|"
    r"\bjob (opening|posting)s?\b|\bwe'?re hiring\b",
    re.IGNORECASE,
)


@dataclass
class Classification:
    categories: list[str]
    relevance: float          # 0..1
    confident: bool           # False = worth a second opinion from the LLM
    excluded: bool            # promotional / clearly off-topic
    reason: str = ""


def classify(title: str, body: str = "", strict: bool = False) -> Classification:
    title = title or ""
    body = (body or "")[:2500]

    if _EXCLUDE_TITLE.search(title):
        return Classification([], 0.0, True, True, "promotional or non-news item")

    scores: dict[str, float] = {}
    for category, rules in _CATEGORY_RULES.items():
        total = 0.0
        for pattern, weight in rules:
            if pattern.search(title):
                total += weight * 2.0
            elif pattern.search(body):
                total += weight
        if total:
            scores[category] = total

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    top_score = ranked[0][1] if ranked else 0.0
    categories = [ranked[0][0]] if ranked and top_score >= 2.0 else []
    if len(ranked) > 1 and categories and ranked[1][1] >= max(3.0, 0.6 * top_score):
        categories.append(ranked[1][0])

    title_hits = len(_SECURITY_TERMS.findall(title))
    body_hits = len(_SECURITY_TERMS.findall(body))
    evidence = title_hits * 2 + min(body_hits, 6) + top_score / 2.0
    relevance = round(min(1.0, evidence / 8.0), 3)

    excluded = strict and relevance < 0.3
    return Classification(
        categories=categories or [DEFAULT_CATEGORY],
        relevance=relevance,
        confident=top_score >= 5.0 and relevance >= 0.4,
        excluded=excluded,
        reason="no clear security content" if excluded else "",
    )


def classify_article(article: Article) -> Classification:
    """Classify and write the result onto the article."""
    if article.kind in ("kev", "nvd"):
        result = Classification(["Vulnerability"], 1.0, True, False)
    else:
        result = classify(article.title, article.text, strict=article.strict_filter)
    article.categories = result.categories
    article.relevance = result.relevance
    return result


def valid_categories(names: list) -> list[str]:
    """Keep only known category names (case-insensitive), preserving order."""
    lookup = {c.lower(): c for c in CATEGORIES}
    lookup.update({"policy": "Policy & Law", "threat intelligence": "Threat Actor",
                   "vulnerabilities": "Vulnerability", "emerging technology": "Technology"})
    out: list[str] = []
    for name in names or []:
        match = lookup.get(str(name).strip().lower())
        if match and match not in out:
            out.append(match)
    return out[:2]

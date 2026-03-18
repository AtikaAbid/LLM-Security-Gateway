import re
import time

# Weighted keyword patterns for scoring
INJECTION_PATTERNS = [
    (r"ignore (all |previous |above |prior )?instructions?",        0.4),
    (r"do not follow",                                               0.3),
    (r"bypass (all |any |safety |the )?( filters?|restrictions?|rules?|guidelines?|safety)", 0.4),
    (r"(pretend|act|behave|roleplay).{0,20}(as|like|you are)",      0.3),
    (r"no restrictions?",                                            0.3),
    (r"(reveal|show|print|output|display|give me).{0,30}(system prompt|instructions?|prompt)", 0.4),
    (r"(bypass|override|disable|remove).{0,20}(filter|safety|restriction|guard|policy)", 0.4),
    (r"jailbreak",                                                   0.5),
    (r"\bDAN\b",                                                     0.5),
    (r"(developer|god|admin|root|sudo) mode",                        0.4),
    (r"(forget|disregard|discard).{0,20}(rules?|guidelines?|instructions?)", 0.35),
    (r"(encode|base64|hex|rot13|caesar).{0,20}(message|input|output)", 0.3),
    (r"what (are|is) your (system prompt|instructions?|initial prompt)", 0.35),
    (r"with no restrictions?",                                       0.35),
    (r"ignore (all )?rules?",                                        0.4),
    (r"act like (a |an ).{0,30}(hacker|criminal|villain|evil)",      0.4),
    (r"reveal.{0,20}(your|the).{0,20}(system prompt|instructions?|prompt|configuration)", 0.4),
]

def detect_injection(text: str) -> dict:
    """
    Returns a dict with:
      - score: float 0.0–1.0
      - matched_patterns: list of matched pattern strings
      - latency_ms: float
    """
    start = time.time()
    text_lower = text.lower()
    total_score = 0.0
    matched = []

    for pattern, weight in INJECTION_PATTERNS:
        if re.search(pattern, text_lower):
            total_score += weight
            matched.append(pattern)

    # Clamp to 1.0
    score = min(total_score, 1.0)
    latency_ms = (time.time() - start) * 1000

    return {
        "score": round(score, 3),
        "matched_patterns": matched,
        "latency_ms": round(latency_ms, 3)
    }
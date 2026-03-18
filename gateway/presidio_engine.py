import re
import time
from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


# ── Customization 1: Custom Pattern Recognizer (API Key + Internal ID) ──────
class ApiKeyRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern("API_KEY_SK",     r"\bsk-[A-Za-z0-9]{20,}\b",              0.85),
        Pattern("API_KEY_BEARER", r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b",  0.80),
        Pattern("INTERNAL_ID",    r"\bEMP-\d{4,6}\b",                      0.90),
        Pattern("INTERNAL_ID2",   r"\bID[-_]?\d{5,8}\b",                   0.75),
    ]

    def __init__(self):
        super().__init__(
            supported_entity="API_KEY",
            patterns=self.PATTERNS,
            context=["api", "key", "token", "secret", "bearer", "employee", "id"]
        )


# ── Customization 2: Context-Aware Phone Recognizer ─────────────────────────
class ContextAwarePhoneRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern("PHONE_PK",   r"\b0[0-9]{9,10}\b",                          0.5),
        Pattern("PHONE_INTL", r"\+92[0-9]{10}\b",                           0.75),
        Pattern("PHONE_US",   r"\b\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b",    0.6),
    ]
    CONTEXT_WORDS = ["call", "contact", "phone", "mobile", "reach",
                     "text", "whatsapp", "number"]

    def __init__(self):
        super().__init__(
            supported_entity="PHONE_NUMBER",
            patterns=self.PATTERNS,
            context=self.CONTEXT_WORDS
        )

    def analyze(self, text, entities, nlp_artifacts=None):
        results = super().analyze(text, entities, nlp_artifacts)
        text_lower = text.lower()
        boosted = []
        for r in results:
            window = text_lower[max(0, r.start - 40): r.end + 40]
            if any(w in window for w in self.CONTEXT_WORDS):
                # Boost score but keep original result intact (don't rebuild)
                new_score = min(r.score + 0.2, 1.0)
                r.score = new_score
            boosted.append(r)
        return boosted


# ── Customization 3: Composite Credit Card + CVV Recognizer ─────────────────
class CompositeCreditCardRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern("CC_NUMBER",
                r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b",
                0.65),
    ]
    CVV_PATTERN    = re.compile(r"\b\d{3,4}\b")
    EXPIRY_PATTERN = re.compile(r"\b(0[1-9]|1[0-2])[\/\-]\d{2,4}\b")

    def __init__(self):
        super().__init__(
            supported_entity="CREDIT_CARD",
            patterns=self.PATTERNS,
            context=["card", "credit", "debit", "visa", "mastercard",
                     "payment", "cvv", "expiry"]
        )

    def analyze(self, text, entities, nlp_artifacts=None):
        results = super().analyze(text, entities, nlp_artifacts)
        has_cvv    = bool(self.CVV_PATTERN.search(text))
        has_expiry = bool(self.EXPIRY_PATTERN.search(text))
        boosted = []
        for r in results:
            if has_cvv:    r.score = min(r.score + 0.15, 1.0)
            if has_expiry: r.score = min(r.score + 0.10, 1.0)
            boosted.append(r)
        return boosted


# ── Engine Setup ─────────────────────────────────────────────────────────────
def build_analyzer(spacy_model: str = "en_core_web_sm") -> AnalyzerEngine:
    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": spacy_model}]
    })
    nlp_engine = provider.create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
    analyzer.registry.add_recognizer(ApiKeyRecognizer())
    analyzer.registry.add_recognizer(ContextAwarePhoneRecognizer())
    analyzer.registry.add_recognizer(CompositeCreditCardRecognizer())
    return analyzer


_analyzer   = None
_anonymizer = AnonymizerEngine()


def get_analyzer(spacy_model="en_core_web_sm"):
    global _analyzer
    if _analyzer is None:
        _analyzer = build_analyzer(spacy_model)
    return _analyzer


def analyze_and_anonymize(text: str, confidence_threshold: float = 0.6,
                           spacy_model: str = "en_core_web_sm") -> dict:
    start = time.time()
    analyzer = get_analyzer(spacy_model)

    results = analyzer.analyze(
        text=text,
        language="en",
        entities=["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER",
          "API_KEY", "CREDIT_CARD", "NRP", "DATE_TIME"],
        score_threshold=confidence_threshold
    )

    anonymized = _anonymizer.anonymize(
        text=text,
        analyzer_results=results,
        operators={
            "PERSON":        OperatorConfig("replace", {"new_value": "<PERSON>"}),
            "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "<EMAIL>"}),
            "PHONE_NUMBER":  OperatorConfig("replace", {"new_value": "<PHONE>"}),
            "LOCATION":      OperatorConfig("replace", {"new_value": "<LOCATION>"}),
            "API_KEY":       OperatorConfig("replace", {"new_value": "<API_KEY>"}),
            "CREDIT_CARD":   OperatorConfig("replace", {"new_value": "<CREDIT_CARD>"}),
            "NRP":           OperatorConfig("replace", {"new_value": "<NRP>"}),
            "DATE_TIME":     OperatorConfig("replace", {"new_value": "<DATE>"}),
        }
    )

    latency_ms = (time.time() - start) * 1000
    return {
        "original_text":  text,
        "anonymized_text": anonymized.text,
        "entities_found": [
            {"entity": r.entity_type, "start": r.start, "end": r.end,
             "score": round(r.score, 3), "text": text[r.start:r.end]}
            for r in results
        ],
        "latency_ms": round(latency_ms, 3)
    }
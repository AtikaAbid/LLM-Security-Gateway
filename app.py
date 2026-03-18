from flask import Flask, request, jsonify
from gateway.injection_detector import detect_injection
from gateway.presidio_engine import analyze_and_anonymize
from gateway.policy_engine import make_policy_decision, load_config
from gateway.llm_backend import call_llm
import time

app = Flask(__name__)
config = load_config()

@app.route("/process", methods=["POST"])
def process():
    data = request.get_json()
    if not data or "text" not in data:
        return jsonify({"error": "Missing 'text' field"}), 400

    user_input = data["text"]
    total_start = time.time()

    # Pipeline
    injection_result = detect_injection(user_input)
    presidio_result  = analyze_and_anonymize(
        user_input,
        confidence_threshold=config["presidio"]["confidence_threshold"],
        spacy_model=config["presidio"]["spacy_model"]
    )
    policy_result = make_policy_decision(injection_result, presidio_result, config)

    llm_response = None
    if policy_result["decision"] in ("ALLOW", "MASK"):
        llm_response = call_llm(policy_result["output_text"])

    total_latency = round((time.time() - total_start) * 1000, 3)

    return jsonify({
        "decision":        policy_result["decision"],
        "reason":          policy_result["reason"],
        "injection_score": injection_result["score"],
        "entities_found":  presidio_result["entities_found"],
        "anonymized_text": presidio_result["anonymized_text"],
        "llm_response":    llm_response["response"] if llm_response else None,
        "latency": {
            "injection_ms": injection_result["latency_ms"],
            "presidio_ms":  presidio_result["latency_ms"],
            "llm_ms":       llm_response["latency_ms"] if llm_response else 0,
            "total_ms":     total_latency
        }
    })

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})

if __name__ == "__main__":
    app.run(debug=True, port=5000)
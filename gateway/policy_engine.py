import yaml
import os

def load_config(path: str = "config/config.yaml") -> dict:
    with open(path, "r") as f:
        return yaml.safe_load(f)

def make_policy_decision(injection_result: dict, presidio_result: dict,
                          config: dict) -> dict:
    """
    Returns:
      - decision: "ALLOW" | "MASK" | "BLOCK"
      - reason: string explanation
      - output_text: the text to pass forward (original, masked, or None)
    """
    inj_cfg = config["injection_detection"]
    pol_cfg = config["policy"]

    score = injection_result["score"]

    # 1. Block on high injection score
    if score >= inj_cfg["block_threshold"]:
        return {
            "decision": "BLOCK",
            "reason": f"Injection score {score} >= block threshold {inj_cfg['block_threshold']}",
            "output_text": None
        }

    # 2. Block on medium injection score (suspicious)
    if score >= inj_cfg["threshold"]:
        return {
            "decision": "BLOCK",
            "reason": f"Injection score {score} >= suspicious threshold {inj_cfg['threshold']}",
            "output_text": None
        }

    # 3. PII found → Mask or Block based on policy
    if presidio_result["entities_found"]:
        action = pol_cfg["on_pii_detected"].upper()
        if action == "BLOCK":
            return {
                "decision": "BLOCK",
                "reason": "PII detected, policy = BLOCK",
                "output_text": None
            }
        else:  # MASK (default)
            return {
                "decision": "MASK",
                "reason": f"PII detected: {[e['entity'] for e in presidio_result['entities_found']]}",
                "output_text": presidio_result["anonymized_text"]
            }

    # 4. All clear
    return {
        "decision": "ALLOW",
        "reason": "No injection or PII detected",
        "output_text": presidio_result["original_text"]
    }
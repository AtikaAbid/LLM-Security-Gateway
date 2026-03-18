import time

def call_llm(text: str) -> dict:
    """
    Mock LLM backend. Replace with real API call if you have a key.
    Returns a fake but realistic response.
    """
    start = time.time()

    # Simple mock responses
    if "hello" in text.lower() or "hi" in text.lower():
        response = "Hello! How can I assist you today?"
    elif "weather" in text.lower():
        response = "I don't have real-time weather access, but I can help with other questions."
    elif "capital" in text.lower():
        response = "I can help with geography questions. What would you like to know?"
    else:
        response = f"Processed your request. (Mock LLM — input length: {len(text)} chars)"

    latency_ms = (time.time() - start) * 1000
    return {"response": response, "latency_ms": round(latency_ms, 3)}
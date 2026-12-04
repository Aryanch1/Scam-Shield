"""
Scam Shield web API (Flask).

Run:  python app.py
Then: POST http://127.0.0.1:5000/check  with JSON {"text": "..."}
      GET  http://127.0.0.1:5000/health

Author: Aryanmouli Cherupalli
License: MIT
"""

from flask import Flask, jsonify, request

from shield import analyze

app = Flask(__name__)


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "scam-shield"})


@app.post("/check")
def check():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Send JSON with a non-empty 'text' field."}), 400
    return jsonify(analyze(text))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)

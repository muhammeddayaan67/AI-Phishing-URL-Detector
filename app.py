import joblib
from flask import Flask, jsonify, render_template, request

from featureextraction import analyze_message, extract_urls
from training_model import get_model, predict_phishing_probability

app = Flask(__name__)
model = get_model()                          # text model (emails and messages)
url_model = joblib.load("url_model.joblib")  # link model (URLs only)


def analyze(message):
    text_prob = predict_phishing_probability(model, message)
    heuristics = analyze_message(message)

    urls = extract_urls(message)
    if urls:
        # Use the riskiest link in the message
        url_prob = float(max(url_model.predict_proba(urls)[:, 1]))
        risk = 0.5 * text_prob + 0.3 * url_prob + 0.2 * heuristics["heuristic_score"]
    else:
        risk = 0.7 * text_prob + 0.3 * heuristics["heuristic_score"]

    if risk >= 0.6:
        verdict = "phishing"
    elif risk >= 0.35:
        verdict = "suspicious"
    else:
        verdict = "safe"

    return {
        "verdict": verdict,
        "risk_score": round(risk * 100, 1),
        "model_probability": round(text_prob * 100, 1),
        "reasons": heuristics["reasons"],
        "urls": heuristics["urls"],
    }


@app.route("/", methods=["GET", "POST"])
def index():
    result, message = None, ""
    if request.method == "POST":
        message = request.form.get("message", "").strip()
        if message:
            result = analyze(message)
    return render_template("index.html", result=result, message=message)


@app.route("/api/predict", methods=["POST"])
def api_predict():
    data = request.get_json(silent=True) or {}
    message = str(data.get("message", "")).strip()
    if not message:
        return jsonify({"error": "Send JSON with a non-empty 'message' field"}), 400
    return jsonify(analyze(message))


if __name__ == "__main__":
    app.run(debug=True)
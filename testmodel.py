from training_model import get_model, predict_phishing_probability
from app import app

model = get_model()


def test_phishing_scores_higher_than_legit():
    phish = predict_phishing_probability(
        model, "Your account is locked. Verify your password now or it will be closed."
    )
    legit = predict_phishing_probability(
        model, "Lecture notes for Unit 4 are attached. See you in class."
    )
    assert 0 <= legit <= 1 and 0 <= phish <= 1
    assert phish > legit


def test_api_ranks_phishing_above_normal_message():
    client = app.test_client()
    bad = client.post("/api/predict", json={
        "message": "Your account is suspended. Verify now at http://bit.ly/x"
    }).get_json()
    good = client.post("/api/predict", json={
        "message": "Lunch at the canteen today?"
    }).get_json()
    assert bad["risk_score"] > good["risk_score"]
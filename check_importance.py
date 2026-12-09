
import joblib
import pandas as pd

from featureextraction import extract_features

saved = joblib.load("models/phishing_model.pkl")
model = saved["model"]
names = saved["feature_names"]

test_urls = [
    "https://google.com",
    "https://www.google.com",
    "https://google.com/login",
    "https://microsoft.com",
    "https://amazon.com",
    "https://github.com",
    "https://www.southbankmosaics.com"
]

for url in test_urls:
    features = extract_features(url)

    X = pd.DataFrame(
        [[features[name] for name in names]],
        columns=names
    )

    prediction = int(model.predict(X)[0])

    # Count individual tree votes
    votes = [int(tree.predict(X)[0]) for tree in model.estimators_]

    print("\n" + "=" * 55)
    print("URL:", url)
    print("FEATURES:", features)
    print("Prediction:", "PHISHING" if prediction == 1 else "LEGITIMATE")
    print("Phishing probability:",
          round(model.predict_proba(X)[0][1] * 100, 2), "%")
    print("Trees voting phishing:", sum(votes), "/", len(votes))

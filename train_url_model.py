"""Train a URL-only classifier and save it as url_model.joblib."""
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

print("Loading data/urls.csv...")
df = pd.read_csv("data/urls.csv")
X_train, X_test, y_train, y_test = train_test_split(
    df["url"], df["label"], test_size=0.2, random_state=42, stratify=df["label"])

# Character n-grams pick up patterns like "verify", "-login", ".xyz" and IP addresses directly from the URL
model = make_pipeline(
    TfidfVectorizer(analyzer="char", ngram_range=(3, 5), sublinear_tf=True,
                    min_df=3, max_features=200_000),
    LogisticRegression(C=3.0, class_weight="balanced", max_iter=1000, solver="liblinear"),
)

print("Training... this can take a few minutes.")
model.fit(X_train, y_train)

print(classification_report(y_test, model.predict(X_test),
                            target_names=["Benign", "Malicious"]))

joblib.dump(model, "url_model.joblib")
print("Saved url_model.joblib")

print("\nSanity checks (should be low, low, high, high):")
for u in ["https://www.chess.com",
          "https://www.paypal.com/login",
          "http://secure-paypal-verify.com/login",
          "http://192.168.10.5/amazon/signin"]:
    print(f"  {model.predict_proba([u])[0][1]:6.1%}  {u}")
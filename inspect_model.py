
import joblib
import pandas as pd

from featureextraction import extract_features

# Load model
saved = joblib.load("models/phishing_model.pkl")
model = saved["model"]

# Show feature importance
importance = pd.DataFrame({
    "Feature": saved["feature_names"],
    "Importance": model.feature_importances_
}).sort_values("Importance", ascending=False)

print("\nFEATURE IMPORTANCE")
print(importance.to_string(index=False))

# Load original dataset
data = pd.read_csv("data/PhiUSIIL_Phishing_URL_Dataset.csv")
data = data[["URL", "label"]].dropna()

# Convert original labels:
# 0 = phishing, 1 = legitimate
data["Class"] = data["label"].map({
    0: "Phishing",
    1: "Legitimate"
})

print("\nDATASET LABEL COUNTS")
print(data["Class"].value_counts())

# Compare average extracted features
print("\nAVERAGE FEATURES BY CLASS")

data["features"] = data["URL"].apply(extract_features)

feature_data = pd.DataFrame(data["features"].tolist())
feature_data["Class"] = data["Class"].values

print(
    feature_data.groupby("Class").mean().round(2).T.to_string()
)

# Show some example URLs
print("\nSAMPLE LEGITIMATE URLS")
print(data[data["Class"] == "Legitimate"]["URL"].head(5).to_string(index=False))

print("\nSAMPLE PHISHING URLS")
print(data[data["Class"] == "Phishing"]["URL"].head(5).to_string(index=False))

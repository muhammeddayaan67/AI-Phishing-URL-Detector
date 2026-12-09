import joblib

from featureextraction import extract_features

# Load trained model
saved = joblib.load("models/phishing_model.pkl")

model = saved["model"]
feature_names = saved["feature_names"]

# Test URL
url = "https://google.com"

# Extract features
features = extract_features(url)

# Arrange features in training order
input_data = [[features[name] for name in feature_names]]

# Get prediction
prediction = model.predict(input_data)[0]

# Get probabilities
probabilities = model.predict_proba(input_data)[0]

print("URL:", url)
print("\nExtracted features:")
print(input_data)

print("\nModel classes:", model.classes_)
print("Prediction:", prediction)
print("Probabilities:", probabilities)
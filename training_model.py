import pandas as pd

# Load the phishing dataset
data = pd.read_csv("data/PhiUSIIL_Phishing_URL_Dataset.csv")

print("Dataset loaded successfully!")

print("Total rows:", data.shape[0])
print("Total columns:", data.shape[1])

print("\nFirst five records:")
print(data.head())

print("\nColumn names:")
print(data.columns.tolist())
print("\nDataset information:")
print(data.info())

print("\nLabel distribution:")
print(data["label"].value_counts())

print("\nMissing values:")
print(data.isnull().sum().sum())
print("\nAll dataset columns:")
print(data.columns.tolist())
# Select the URL column
urls = data["URL"]

# Select the label column
labels = data["label"]

# Display the first 5 URLs
print(urls.head())

# Display the first 5 labels
print(labels.head())
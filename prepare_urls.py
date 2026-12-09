"""Convert the PhiUSIIL dataset into data/urls.csv (columns: url, label).

PhiUSIIL labels: 1 = legitimate, 0 = phishing.
Our labels:      0 = benign,     1 = malicious.
"""
import pandas as pd

RAW_FILE = "data/urls_raw.csv"
URL_COL = "URL"
LABEL_COL = "label"
MAX_PER_CLASS = 50_000   # lower this to 20_000 if training runs out of memory

# Only load the two columns we need, which saves memory
df = pd.read_csv(RAW_FILE, usecols=[URL_COL, LABEL_COL])
df = df.dropna()
df.columns = ["url", "raw_label"]
df["url"] = df["url"].astype(str).str.strip()
df = df[df["url"].str.len() > 4].drop_duplicates(subset=["url"])

# Flip the labels: PhiUSIIL 0 (phishing) becomes our 1 (malicious)
df["label"] = 1 - df["raw_label"].astype(int)

print("Before sampling (0 = benign, 1 = malicious):")
print(df["label"].value_counts())

parts = [g.sample(min(len(g), MAX_PER_CLASS), random_state=42) for _, g in df.groupby("label")]
out = pd.concat(parts).sample(frac=1, random_state=42)[["url", "label"]]
out.to_csv("data/urls.csv", index=False)

print("Saved", len(out), "rows:")
print(out["label"].value_counts())
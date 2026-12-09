"""Train / load the text classifier (TF-IDF + Logistic Regression)."""
import os

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

MODEL_PATH = "phishing_model.joblib"
DATA_PATH = "data/phishing_data.csv"  # optional: columns "text" and "label" (1 = phishing, 0 = legit)

# Small built-in dataset so the project runs out of the box (demo only).
SAMPLE_DATA = [
    # ---- phishing (label 1) ----
    ("Your account has been suspended due to unusual activity. Verify your identity now: http://secure-paypal-verify.com/login", 1),
    ("URGENT: your bank account will be blocked within 24 hours. Update your KYC immediately at http://sbi-kyc-update.top", 1),
    ("Congratulations! You have won a prize of 50,000 INR. Claim now by sending your bank details.", 1),
    ("Dear customer, we noticed a login from a new device. Confirm your password here: http://192.168.10.5/amazon/signin", 1),
    ("Your Netflix payment failed. Update your billing information today to avoid cancellation: http://netflix-billing-update.xyz", 1),
    ("Share your OTP with our executive to receive your refund of Rs 4999 immediately.", 1),
    ("Action required: your mailbox is full. Enter your password to keep receiving emails: http://mail-login-secure.ga", 1),
    ("Your PAN card is linked to a suspended status. Call us and provide your Aadhaar number and PIN now.", 1),
    ("FINAL NOTICE!!! Your parcel could not be delivered. Pay the fee here: http://bit.ly/track-parcel-now", 1),
    ("Microsoft security alert: your Outlook account will be closed permanently today. Login immediately to keep your data.", 1),
    ("Dear user, your account is locked. Reset your password using this link: http://apple.id-verify-account.com", 1),
    ("You have been selected for a free iPhone. Click the link and enter your credit card details to claim it.", 1),
    ("Income tax department: you are eligible for a refund. Reply with your bank account number and password.", 1),
    ("Your Google account will be suspended in 2 hours. Confirm your identity at http://accounts-google-security.cf/verify", 1),
    ("Hi, this is HR. Please review the salary revision and enter your office login credentials to open the file.", 1),
    ("Unusual sign-in attempt blocked. Verify now or your account will be terminated: https://instagram-help-center.work", 1),
    ("Pending transaction of Rs 25000. If this was not you, cancel now at http://hdfc-cancel-txn.top and enter your card PIN.", 1),
    ("Hello dear, I am a prince and need your help to transfer 10 million dollars. Send your account number to proceed.", 1),
    ("Your electricity will be disconnected tonight. Pay the pending bill immediately: http://bill-payment-urgent.xyz", 1),
    ("Verify your email to continue using our service: http://tinyurl.com/verify-now-acc", 1),
    ("Your Amazon order #39821 is on hold. Confirm your credit card details at http://amazon-order-hold.ml to release it.", 1),
    ("Dear employee, password expiry notice. Reply with your current password within 24 hours to avoid lockout.", 1),
    ("You have a new voicemail. Login with your mailbox password to listen: http://192.168.1.20/voicemail", 1),
    ("Congratulations winner! Your lottery prize is waiting. Send a processing fee in gift cards to claim it.", 1),
    # ---- legitimate (label 0) ----
    ("Hi team, the project review meeting is moved to 3 PM tomorrow in Room 204. Please bring the updated report.", 0),
    ("Your Amazon order #11234 has shipped and will arrive on Friday. Track it in the official Amazon app.", 0),
    ("Reminder: your electricity bill for November is due on the 15th. You can pay through the official website.", 0),
    ("Thanks for registering with the college library. Your membership ID is LIB-2231.", 0),
    ("Your monthly bank statement for October is now available. Log in to the app to view it.", 0),
    ("Lunch at the canteen today? Let me know if you want to join.", 0),
    ("Your flight 6E-234 to Delhi is confirmed. Check-in opens 24 hours before departure.", 0),
    ("Please find attached the lecture notes for Unit 3. Let me know if you have any questions.", 0),
    ("Happy birthday! Hope you have a wonderful day with your family.", 0),
    ("Your Netflix subscription has renewed successfully. Thank you for being a member.", 0),
    ("The assignment deadline has been extended to Friday. Submit it through the college portal as usual.", 0),
    ("Can we move our call to 4 PM? I have a clash in the morning.", 0),
    ("Your Google Drive storage report for this month shows 60 percent usage. No action is needed.", 0),
    ("Hi Priya, attached is the invoice for the design work we discussed. Payment terms are net 30.", 0),
    ("The hackathon registration is open until next Monday. Visit the event page for details.", 0),
    ("Your password was changed successfully. If this was not you, contact support through the official app.", 0),
    ("Team lunch is planned for Thursday. Please confirm your attendance in the group chat.", 0),
    ("Your parcel has been delivered to the front desk. Please collect it during office hours.", 0),
    ("Minutes of yesterday's sprint meeting are uploaded to the shared drive.", 0),
    ("The exam timetable has been published on the university website. Please check it before Friday.", 0),
    ("Your doctor appointment is confirmed for 10 AM on Monday at City Clinic.", 0),
    ("Weekly newsletter: top stories, upcoming events and tips for the placement season.", 0),
    ("Good morning, sharing the slides for today's workshop. See you at 11.", 0),
    ("Your UPI payment of Rs 350 to Ravi Stores was successful.", 0),
]


def load_dataset():
    if os.path.exists(DATA_PATH):
        df = pd.read_csv(DATA_PATH).dropna(subset=["text", "label"])
        print(f"Loaded {len(df)} rows from {DATA_PATH}")
        return df["text"].astype(str).tolist(), df["label"].astype(int).tolist()

    print("No CSV found, using the small built-in sample data (demo only).")
    texts, labels = zip(*SAMPLE_DATA)
    return list(texts), list(labels)


def train_model():
    texts, labels = load_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    model = make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, max_features=20000),
        LogisticRegression(max_iter=1000, C=2.0, class_weight="balanced"),
    )
    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    print(f"\nTest accuracy: {accuracy_score(y_test, preds):.2%}")
    print(classification_report(y_test, preds, target_names=["Legitimate", "Phishing"]))

    joblib.dump(model, MODEL_PATH)
    print(f"Model saved to {MODEL_PATH}")
    return model


def get_model():
    if os.path.exists(MODEL_PATH):
        return joblib.load(MODEL_PATH)
    return train_model()


def predict_phishing_probability(model, text):
    # classes_ = [0, 1], so column 1 is the phishing probability
    return float(model.predict_proba([text])[0][1])


if __name__ == "__main__":
    train_model()
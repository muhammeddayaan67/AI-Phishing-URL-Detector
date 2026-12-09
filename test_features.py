from featureextraction import analyze_text, analyze_message


def text_reasons(text):
    # analyze_text returns (reason, weight) tuples, so keep only the reason
    return [reason for reason, _ in analyze_text(text)]


def test_safe_message_has_no_findings():
    result = analyze_message("Hi team, the project meeting is moved to 3 PM tomorrow in Room 204.")
    assert result["reasons"] == []
    assert result["heuristic_score"] == 0
    assert result["urls"] == []


def test_urgent_password_text_flagged():
    reasons = text_reasons("URGENT: verify your password immediately")
    assert any("Urgent" in r for r in reasons)
    assert any("sensitive" in r.lower() for r in reasons)


def test_phishing_message_with_link_scores_high():
    msg = "Your account is suspended. Verify now: http://secure-paypal-verify.com/login"
    result = analyze_message(msg)
    assert result["heuristic_score"] > 0.3
    assert len(result["urls"]) == 1
    assert result["urls"][0]["flags"]
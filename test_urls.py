from featureextraction import analyze_url


def flags(url):
    return [reason for reason, _ in analyze_url(url)]


def test_official_domain_not_flagged_as_fake_brand():
    assert not any("not an official" in f for f in flags("https://www.paypal.com/home"))


def test_lookalike_brand_domain_flagged():
    assert any("not an official" in f for f in flags("http://secure-paypal-verify.com"))


def test_ip_address_flagged():
    assert any("IP address" in f for f in flags("http://192.168.10.5/amazon/signin"))


def test_shortener_flagged():
    assert any("shortener" in f for f in flags("http://bit.ly/track"))


def test_plain_http_flagged():
    assert any("HTTPS" in f for f in flags("http://example.com"))


def test_at_sign_flagged():
    assert any("'@'" in f for f in flags("http://paypal.com@evil.com"))
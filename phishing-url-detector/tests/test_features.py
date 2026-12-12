from phishdetect.features import FEATURE_NAMES, explain, extract, parse, to_vector


def test_vector_matches_feature_names():
    assert len(to_vector("https://example.com")) == len(FEATURE_NAMES)


def test_scheme_is_added_when_missing():
    assert parse("example.com/a").scheme == "http"


def test_registered_domain_handles_country_tld():
    assert parse("https://shop.bbc.co.uk/x").registered_domain == "bbc.co.uk"
    assert parse("https://a.b.example.com").registered_domain == "example.com"
    assert parse("https://a.b.example.com").subdomain == "a.b"


def test_ip_host_and_at_symbol():
    assert extract("http://192.168.1.5/login")["has_ip_host"] == 1
    assert extract("http://www.paypal.com@evil.top/x")["has_at_symbol"] == 1


def test_brand_spoof_detected_but_not_on_real_domain():
    assert extract("http://paypal.evil-site.top/login")["brand_in_subdomain_or_path"] == 1
    assert extract("https://www.paypal.com/signin")["brand_in_subdomain_or_path"] == 0


def test_punycode_flag():
    assert extract("http://xn--pple-43d.com")["has_punycode"] == 1


def test_explain_orders_high_severity_first():
    flags = explain("http://185.1.2.3/paypal/login/verify")
    assert flags and flags[0]["severity"] == "high"


def test_garbage_input_does_not_crash():
    for bad in ["", "   ", "http://[::1", "://", "a" * 5000]:
        assert len(to_vector(bad)) == len(FEATURE_NAMES)

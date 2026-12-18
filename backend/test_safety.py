from safety import is_safe_url


def test_loopback_ip_is_blocked():
    assert is_safe_url("http://127.0.0.1") is False


def test_localhost_name_is_blocked():
    assert is_safe_url("http://localhost") is False


def test_private_network_ip_is_blocked():
    assert is_safe_url("http://192.168.1.1") is False


def test_cloud_metadata_address_is_blocked():
    assert is_safe_url("http://169.254.169.254") is False


def test_non_http_scheme_is_blocked():
    assert is_safe_url("ftp://example.com") is False


def test_url_without_hostname_is_blocked():
    assert is_safe_url("http://") is False


def test_normal_public_site_is_allowed():
    # Needs an internet connection, because the function looks up DNS.
    assert is_safe_url("https://example.com") is True
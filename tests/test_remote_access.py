import pytest

from eshok_app_manager.remote_access import RemoteAccessError, normalize_public_url


def test_normalize_public_url_accepts_stable_https_host():
    assert normalize_public_url("https://App-Manager.example.com/") == (
        "https://app-manager.example.com"
    )


def test_normalize_public_url_preserves_non_default_port():
    assert normalize_public_url("https://manager.example.com:8443") == (
        "https://manager.example.com:8443"
    )


@pytest.mark.parametrize(
    "value",
    [
        "http://manager.example.com",
        "https://manager.example.com/api/v1",
        "https://user:pass@manager.example.com",
        "https://manager.example.com?token=secret",
        "https://manager.example.com#fragment",
        "not-a-url",
        "https://",
    ],
)
def test_normalize_public_url_rejects_unsafe_or_non_origin_urls(value):
    with pytest.raises(RemoteAccessError):
        normalize_public_url(value)

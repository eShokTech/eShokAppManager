from eshok_app_manager.client import AppManagerClient


class _Response:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return b"[]"


class _RecordingOpener:
    def __init__(self):
        self.timeout = None

    def open(self, _request, *, timeout):
        self.timeout = timeout
        return _Response()


def test_source_release_catalog_allows_github_upstream_timeout():
    client = AppManagerClient("http://127.0.0.1:8787")
    opener = _RecordingOpener()
    client._opener = opener

    assert client.list_source_update_releases("test-token") == []
    assert opener.timeout == 35.0

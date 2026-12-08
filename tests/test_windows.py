import ctypes
import logging
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.skipif(
    not hasattr(ctypes, "WinDLL"), reason="Requires the Windows WebAuthn API"
)


@pytest.mark.parametrize("blob", [b"", b"stored data"])
def test_large_blob_read_success(blob):
    from fido2.client.win_api import (
        WebAuthNLargeBlobOperation,
        WebAuthNLargeBlobStatus,
    )
    from fido2.client.windows import _large_blob_outputs, _wrap_ext

    assertion = SimpleNamespace(
        dwVersion=2,
        dwCredLargeBlobStatus=WebAuthNLargeBlobStatus.SUCCESS,
        cred_large_blob=blob,
    )
    result = _large_blob_outputs(assertion, WebAuthNLargeBlobOperation.GET)
    assert _wrap_ext("largeBlob", result).blob == blob


@pytest.mark.parametrize(
    "code, level, diagnostic",
    [
        (0, logging.DEBUG, "NONE"),
        (5, logging.DEBUG, "NOT_FOUND"),
        (7, logging.DEBUG, "LACK_OF_SPACE"),
        (8, logging.WARNING, "PLATFORM_ERROR"),
        (9, logging.WARNING, "AUTHENTICATOR_ERROR"),
        (42, logging.WARNING, "unknown status 42"),
    ],
)
def test_large_blob_failure(code, level, diagnostic, caplog):
    from fido2.client.win_api import WebAuthNLargeBlobOperation as Operation
    from fido2.client.windows import _large_blob_outputs

    assertion = SimpleNamespace(dwVersion=2, dwCredLargeBlobStatus=code)
    with caplog.at_level(logging.DEBUG, logger="fido2.client.windows"):
        assert _large_blob_outputs(assertion, Operation.GET) == {}
        assert _large_blob_outputs(assertion, Operation.SET) == {"written": False}
    assert [record.levelno for record in caplog.records] == [level, level]
    assert all(record.message.endswith(diagnostic) for record in caplog.records)


def test_large_blob_write_success():
    from fido2.client.win_api import WebAuthNLargeBlobOperation as Operation
    from fido2.client.win_api import WebAuthNLargeBlobStatus
    from fido2.client.windows import _large_blob_outputs

    assertion = SimpleNamespace(
        dwVersion=2, dwCredLargeBlobStatus=WebAuthNLargeBlobStatus.SUCCESS
    )
    assert _large_blob_outputs(assertion, Operation.SET) == {"written": True}


def test_large_blob_status_not_available_or_not_requested():
    from fido2.client.win_api import WebAuthNLargeBlobOperation as Operation
    from fido2.client.windows import _large_blob_outputs

    assert _large_blob_outputs(SimpleNamespace(dwVersion=1), Operation.GET) == {}
    assert _large_blob_outputs(SimpleNamespace(dwVersion=1), Operation.SET) == {
        "written": False
    }
    assert _large_blob_outputs(SimpleNamespace(), Operation.NONE) is None

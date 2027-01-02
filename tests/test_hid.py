# Copyright (c) 2013 Yubico AB
# All rights reserved.
#
#   Redistribution and use in source and binary forms, with or
#   without modification, are permitted provided that the following
#   conditions are met:
#
#    1. Redistributions of source code must retain the above copyright
#       notice, this list of conditions and the following disclaimer.
#    2. Redistributions in binary form must reproduce the above
#       copyright notice, this list of conditions and the following
#       disclaimer in the documentation and/or other materials provided
#       with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
# FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
# INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
# BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
# ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

import itertools
import struct
import sys
import threading
import time
from unittest.mock import Mock, patch

import pytest

from fido2.hid import CtapHidDevice, open_device
from fido2.hid.base import parse_report_descriptor


def test_parse_report_descriptor_1():
    max_in_size, max_out_size = parse_report_descriptor(
        bytes.fromhex(
            "06d0f10901a1010920150026ff007508954081020921150026ff00750895409102c0"
        )
    )

    assert max_in_size == 64
    assert max_out_size == 64


def test_parse_report_descriptor_2():
    with pytest.raises(ValueError):
        parse_report_descriptor(
            bytes.fromhex(
                "05010902a1010901a10005091901290515002501950575018102950175038101"
                "05010930093109381581257f750895038106c0c0"
            )
        )


@pytest.mark.parametrize("enumerate_devices", [False, True])
@pytest.mark.parametrize("close_fails", [False, True])
@pytest.mark.parametrize(
    "error", [OSError("disconnected during INIT"), KeyboardInterrupt()]
)
def test_failed_open_closes_connection(enumerate_devices, close_fails, error):
    descriptor = Mock(report_size_out=64)
    connection = Mock()
    if close_fails:
        connection.close.side_effect = OSError("close failed")
    with (
        patch("fido2.hid.list_descriptors", return_value=[descriptor]),
        patch("fido2.hid.get_descriptor", return_value=descriptor),
        patch("fido2.hid.open_connection", return_value=connection),
        patch.object(CtapHidDevice, "call", side_effect=error),
        pytest.raises(type(error)) as raised,
    ):
        if enumerate_devices:
            next(CtapHidDevice.list_devices())
        else:
            open_device("fake-hid")
    assert raised.value is error
    connection.close.assert_called_once_with()


@pytest.mark.parametrize("enumerate_devices", [False, True])
def test_successful_open_transfers_connection_to_device(enumerate_devices):
    descriptor = Mock(report_size_out=64)
    connection = Mock()
    nonce = b"12345678"
    response = nonce + struct.pack(">IBBBBB", 1, 2, 3, 4, 5, 4)
    with (
        patch("fido2.hid.list_descriptors", return_value=[descriptor]),
        patch("fido2.hid.get_descriptor", return_value=descriptor),
        patch("fido2.hid.open_connection", return_value=connection),
        patch("fido2.hid.os.urandom", return_value=nonce),
        patch.object(CtapHidDevice, "call", return_value=response),
    ):
        if enumerate_devices:
            device = next(CtapHidDevice.list_devices())
        else:
            device = open_device("fake-hid")
    connection.close.assert_not_called()
    assert device.device_version == (3, 4, 5)
    device.close()
    connection.close.assert_called_once_with()


def _patch_posix_backend(backend, paths_fn, get_desc_fn):
    """Return a context manager patching device discovery and descriptor reads."""
    from contextlib import ExitStack

    stack = ExitStack()
    if backend == "linux":
        from fido2.hid import linux as mod

        stack.enter_context(
            patch.object(mod.glob, "glob", side_effect=lambda _: paths_fn())
        )
        stack.enter_context(
            patch.object(mod, "get_descriptor", side_effect=get_desc_fn)
        )
    elif backend == "freebsd":
        from fido2.hid import freebsd as mod

        stack.enter_context(
            patch.object(mod.glob, "glob", side_effect=lambda _: paths_fn())
        )
        stack.enter_context(
            patch.object(mod, "get_descriptor", side_effect=get_desc_fn)
        )
        stack.enter_context(patch.object(mod, "_enumerate", return_value=[]))
    elif backend == "netbsd":
        import errno
        from fido2.hid import netbsd as mod

        def netbsd_get_descriptor(path):
            active = paths_fn()
            if path not in active:
                raise OSError(errno.ENOENT, "No such file or directory")
            return get_desc_fn(path)

        stack.enter_context(
            patch.object(mod, "get_descriptor", side_effect=netbsd_get_descriptor)
        )
    elif backend == "openbsd":
        from fido2.hid import openbsd as mod

        stack.enter_context(
            patch.object(
                mod.os,
                "listdir",
                side_effect=lambda _: [p.rsplit("/", 1)[-1] for p in paths_fn()],
            )
        )
        stack.enter_context(
            patch.object(mod, "get_descriptor", side_effect=get_desc_fn)
        )
    else:
        raise AssertionError(f"Unknown backend: {backend}")
    return mod, stack


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX HID backends")
@pytest.mark.parametrize("backend", ["linux", "freebsd", "netbsd", "openbsd"])
def test_failed_cache_thread_safe_deduplicates_logging(backend):
    barrier = threading.Barrier(2, timeout=5)
    logged = []

    def fail_open(path):
        barrier.wait()
        raise PermissionError(f"cannot open {path}")

    def slow_debug(*args, **kwargs):
        time.sleep(0.05)
        logged.append(args)

    device_path = (
        "/dev/uhid0"
        if backend == "netbsd"
        else ("/dev/fido/0" if backend == "openbsd" else "/dev/hidraw0")
    )

    mod, stack = _patch_posix_backend(backend, lambda: [device_path], fail_open)
    with (
        stack,
        patch.object(mod, "_failed_cache", set()),
        patch.object(mod.logger, "debug", side_effect=slow_debug),
    ):
        errors = []

        def worker():
            try:
                assert mod.list_descriptors() == []
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            assert not t.is_alive()

        assert errors == []
        assert len(logged) == 1
        assert device_path in mod._failed_cache


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX HID backends")
@pytest.mark.parametrize("backend", ["linux", "freebsd", "netbsd", "openbsd"])
def test_failed_cache_concurrent_mutation_and_eviction(backend):
    prefix = (
        "/dev/uhid"
        if backend == "netbsd"
        else ("/dev/fido/" if backend == "openbsd" else "/dev/hidraw")
    )
    all_paths = [f"{prefix}{i}" for i in range(20)]
    counter = itertools.count()

    def alternating_paths():
        return all_paths if next(counter) % 2 == 0 else []

    def fail_open(path):
        raise PermissionError(f"cannot open {path}")

    mod, stack = _patch_posix_backend(backend, alternating_paths, fail_open)
    with (
        stack,
        patch.object(mod, "_failed_cache", set()),
        patch.object(mod.logger, "debug"),
    ):
        errors = []

        def worker():
            try:
                for _ in range(30):
                    mod.list_descriptors()
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
            assert not t.is_alive()

        assert errors == []

    # Verify stale entries are evicted when devices disappear
    mod2, stack2 = _patch_posix_backend(backend, lambda: [], fail_open)
    with stack2, patch.object(mod2, "_failed_cache", set(all_paths)):
        assert mod2.list_descriptors() == []
        assert mod2._failed_cache == set()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX HID backends")
def test_freebsd_uhid_fallback_failed_cache_thread_safe():
    from fido2.hid import freebsd as mod

    barrier = threading.Barrier(2, timeout=5)
    logged = []
    dev = Mock(
        vendor_id=0x1050,
        product_id=0x0407,
        name="YubiKey",
        serial_number="1234",
        path="/dev/uhid0",
    )

    def fail_read(*args):
        barrier.wait()
        raise PermissionError("cannot open uhid")

    def slow_debug(*args, **kwargs):
        time.sleep(0.05)
        logged.append(args)

    with (
        patch.object(mod.glob, "glob", return_value=[]),
        patch.object(mod, "_enumerate", return_value=[dev]),
        patch.object(mod, "_read_descriptor", side_effect=fail_read),
        patch.object(mod, "_failed_cache", set()),
        patch.object(mod.logger, "debug", side_effect=slow_debug),
    ):
        errors = []

        def worker():
            try:
                assert mod.list_descriptors() == []
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            assert not t.is_alive()

        assert errors == []
        assert len(logged) == 1
        assert "/dev/uhid0" in mod._failed_cache


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX HID backends")
def test_netbsd_non_oserror_failed_cache_thread_safe():
    import errno
    from fido2.hid import netbsd as mod

    barrier = threading.Barrier(2, timeout=5)
    logged = []

    def fail_open(path):
        if path != "/dev/uhid0":
            raise OSError(errno.ENOENT, "No such file or directory")
        barrier.wait()
        raise RuntimeError("unexpected failure")

    def slow_debug(*args, **kwargs):
        time.sleep(0.05)
        logged.append(args)

    with (
        patch.object(mod, "get_descriptor", side_effect=fail_open),
        patch.object(mod, "_failed_cache", set()),
        patch.object(mod.logger, "debug", side_effect=slow_debug),
    ):
        errors = []

        def worker():
            try:
                assert mod.list_descriptors() == []
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            assert not t.is_alive()

        assert errors == []
        assert len(logged) == 1
        assert "/dev/uhid0" in mod._failed_cache


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX HID backends")
def test_netbsd_success_keeps_present_and_prunes_missing():
    import errno
    from fido2.hid import netbsd as mod

    descriptor = Mock()

    def get_desc(path):
        if path == "/dev/uhid0":
            return descriptor
        raise OSError(errno.ENOENT, "No such file or directory")

    with (
        patch.object(mod, "get_descriptor", side_effect=get_desc),
        patch.object(mod, "_failed_cache", {"/dev/uhid0", "/dev/uhid1"}),
    ):
        assert mod.list_descriptors() == [descriptor]
        assert mod._failed_cache == {"/dev/uhid0"}

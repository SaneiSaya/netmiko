"""Offline regression tests for the fork-specific driver."""

import logging

import paramiko
import pytest

from netmiko import ConnectHandler
from netmiko.fortinet import FortinetSSH, FortinetSSHIBMCLOUD
from netmiko.fortinet.fortinet_ssh_ibmcloud import FortinetSSH as LegacyIBMDriver


@pytest.fixture(autouse=True)
def isolate_log_filters(monkeypatch):
    # The offline connections are deliberately not opened on real devices.
    # Keep their secret filters isolated from tests asserting logger cleanup.
    logger = logging.getLogger("netmiko")
    monkeypatch.setattr(logger, "filters", list(logger.filters))


@pytest.mark.parametrize(
    ("device_type", "expected"),
    [
        ("fortinet", FortinetSSH),
        ("fortinet_ibmcloud", FortinetSSHIBMCLOUD),
        ("fortinet_ibmcloud_ssh", FortinetSSHIBMCLOUD),
    ],
)
def test_driver_dispatch(device_type, expected):
    conn = ConnectHandler(
        host="example.invalid", device_type=device_type, auto_connect=False
    )
    assert type(conn) is expected
    assert LegacyIBMDriver is FortinetSSHIBMCLOUD


@pytest.mark.parametrize("device_type", ["fortinet", "fortinet_ibmcloud"])
def test_kex_isolation(device_type, monkeypatch):
    before = tuple(paramiko.Transport._preferred_kex)
    monkeypatch.setattr(FortinetSSH, "establish_connection", lambda self: None)
    monkeypatch.setattr(FortinetSSH, "_try_session_preparation", lambda self: None)
    monkeypatch.setattr(
        FortinetSSHIBMCLOUD, "_try_session_preparation", lambda self: None
    )

    constraints = {"ciphers": ["aes128-cbc"], "pubkeys": ["ssh-rsa"]}
    conn = ConnectHandler(
        host="example.invalid",
        device_type=device_type,
        disabled_algorithms=constraints,
        auto_connect=True,
    )
    assert tuple(paramiko.Transport._preferred_kex) == before
    assert constraints == {"ciphers": ["aes128-cbc"], "pubkeys": ["ssh-rsa"]}
    assert conn.disabled_algorithms["ciphers"] == ["aes128-cbc"]
    assert conn.disabled_algorithms["pubkeys"] == ["ssh-rsa"]
    assert set(conn.disabled_algorithms["kex"]) == set(before) - conn.preferred_kex


@pytest.mark.parametrize("kex", [[], ["diffie-hellman-group-exchange-sha1"]])
def test_explicit_kex_setting_retained(kex):
    conn = ConnectHandler(
        host="example.invalid",
        device_type="fortinet_ibmcloud",
        disabled_algorithms={"kex": kex, "ciphers": ["aes128-cbc"]},
        auto_connect=False,
    )
    assert conn.disabled_algorithms == {"kex": kex, "ciphers": ["aes128-cbc"]}


def test_ibmcloud_unknown_v7_console_mode(monkeypatch):
    conn = FortinetSSHIBMCLOUD.__new__(FortinetSSHIBMCLOUD)
    conn._vdoms = False
    monkeypatch.setattr(
        conn, "_send_command_str", lambda *args, **kwargs: "Permission denied"
    )
    with pytest.raises(ValueError, match="Unable to determine the output mode"):
        conn._get_output_mode_v7()

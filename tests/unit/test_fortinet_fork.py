"""Offline compatibility regressions for the restricted Fortinet driver."""

from unittest.mock import Mock, call, patch

import paramiko
import pytest

from netmiko import ConnectHandler
from netmiko.cisco_base_connection import CiscoSSHConnection
from netmiko.fortinet import FortinetSSH, FortinetSSHIBMCLOUD
from netmiko.fortinet.fortinet_ssh_ibmcloud import FortinetSSH as LegacyIBMDriver


@pytest.mark.parametrize(
    ("device_type", "expected"),
    [
        ("fortinet", FortinetSSH),
        ("fortinet_ibmcloud", FortinetSSHIBMCLOUD),
        ("fortinet_ibmcloud_ssh", FortinetSSHIBMCLOUD),
    ],
)
def test_dispatch(device_type, expected):
    conn = ConnectHandler(host="example.invalid", device_type=device_type, auto_connect=False)
    try:
        assert type(conn) is expected
        assert LegacyIBMDriver is FortinetSSHIBMCLOUD
    finally:
        conn.disconnect()


@pytest.mark.parametrize("device_type", ["fortinet", "fortinet_ibmcloud"])
@pytest.mark.parametrize(
    "restrictions", [None, {"kex": ["diffie-hellman-group1-sha1"], "ciphers": ["aes128-cbc"]}]
)
def test_default_and_caller_kex(device_type, restrictions):
    before = paramiko.Transport._preferred_kex
    with (
        patch.object(FortinetSSH, "establish_connection"),
        patch.object(FortinetSSH, "_try_session_preparation"),
    ):
        conn = ConnectHandler(
            host="example.invalid",
            device_type=device_type,
            disabled_algorithms=restrictions,
        )
    try:
        assert conn.disabled_algorithms == restrictions
        assert paramiko.Transport._preferred_kex == before
    finally:
        conn.disconnect()


def mock_connection(known_mode=None, vdom=False, output="output : standard"):
    conn = ConnectHandler(
        host="example.invalid",
        device_type="fortinet_ibmcloud",
        known_output_mode=known_mode,
        auto_connect=False,
    )
    conn._test_channel_read = Mock(return_value="device#")
    conn.set_base_prompt = Mock()
    conn._vdoms_enabled = Mock(return_value=vdom)
    conn._determine_os_version = Mock(return_value="v7_or_later")
    conn._send_command_str = Mock(return_value=output)
    conn.send_multiline = Mock(return_value="")
    conn._config_global = Mock(return_value="")
    conn._exit_config_global = Mock(return_value="")
    return conn


@pytest.mark.parametrize("vdom", [False, True])
def test_known_standard_never_changes_paging(vdom):
    conn = mock_connection("standard", vdom)
    try:
        conn.session_preparation()
        with patch.object(CiscoSSHConnection, "cleanup"):
            conn.cleanup()
        conn._send_command_str.assert_not_called()
        conn.send_multiline.assert_not_called()
        conn._config_global.assert_not_called()
        conn._exit_config_global.assert_not_called()
        assert conn._original_output_mode == "standard"
    finally:
        conn.disconnect()


@pytest.mark.parametrize("vdom", [False, True])
def test_known_more_changes_and_restores_paging(vdom):
    conn = mock_connection("more", vdom)
    try:
        conn.session_preparation()
        assert conn._output_mode == "standard"
        with patch.object(CiscoSSHConnection, "cleanup"):
            conn.cleanup()
        conn._send_command_str.assert_not_called()
        assert conn.send_multiline.call_args_list == [
            call(
                ["config system console", "set output standard", "end"],
                expect_string=conn.prompt_pattern,
            ),
            call(
                ["config system console", "set output more", "end"],
                expect_string=conn.prompt_pattern,
            ),
        ]
        assert conn._config_global.call_count == (2 if vdom else 0)
        assert conn._exit_config_global.call_count == (2 if vdom else 0)
    finally:
        # Avoid a second simulated restoration from disconnect.
        conn._original_output_mode = "standard"
        conn.disconnect()


@pytest.mark.parametrize(
    ("version", "output", "read_command"),
    [
        ("v7_or_later", "output : standard", "get system console"),
        ("v6_or_earlier", "    set output standard", "show full-configuration system console"),
    ],
)
def test_no_override_uses_upstream_probe(version, output, read_command):
    conn = mock_connection(output=output)
    conn._determine_os_version = Mock(return_value=version)
    try:
        conn.session_preparation()
        assert conn._original_output_mode == "standard"
        assert conn._send_command_str.call_args.args[0] == read_command
        conn.send_multiline.assert_not_called()
    finally:
        conn.disconnect()


def test_denied_probe_fails_without_paging_change():
    conn = mock_connection(output="Permission denied")
    try:
        with pytest.raises(ValueError, match="Unable to determine the output mode"):
            conn.session_preparation()
        conn.send_multiline.assert_not_called()
    finally:
        conn.disconnect()


def test_invalid_mode_rejected_without_connecting():
    with patch.object(FortinetSSH, "establish_connection") as connect:
        with pytest.raises(ValueError, match="known_output_mode"):
            ConnectHandler(
                host="example.invalid", device_type="fortinet_ibmcloud", known_output_mode="guess"
            )
        connect.assert_not_called()

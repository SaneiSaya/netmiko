"""Explicit compatibility driver for restricted Fortinet CLI accounts."""

from typing import Any, Literal, Optional

from netmiko.fortinet.fortinet_ssh import FortinetSSH as _FortinetSSH


class FortinetSSHIBMCLOUD(_FortinetSSH):
    """Use current Fortinet behavior with an explicit, verified console mode.

    A restricted account may be unable to read the console setting. If a network
    engineer has verified that setting independently, pass known_output_mode
    instead of guessing. The normal upstream probe is the default.
    """

    def __init__(
        self,
        *args: Any,
        known_output_mode: Optional[Literal["more", "standard"]] = None,
        **kwargs: Any,
    ) -> None:
        if known_output_mode not in (None, "more", "standard"):
            raise ValueError("known_output_mode must be 'more', 'standard', or None")
        self.known_output_mode = known_output_mode
        super().__init__(*args, **kwargs)

    def _get_output_mode(self) -> str:
        if self.known_output_mode is not None:
            return self.known_output_mode
        return super()._get_output_mode()


# Keep compatibility with the legacy direct import from this module.
FortinetSSH = FortinetSSHIBMCLOUD

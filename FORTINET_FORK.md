# Fortinet fork compatibility (modernization candidate)

This branch tracks the pinned upstream Netmiko 4.8 development revision. The
standard `fortinet` driver is unchanged from upstream. Use the explicit
`fortinet_ibmcloud` device type (or `fortinet_ibmcloud_ssh`) for restricted
accounts whose ordinary console-mode read may be unavailable.

If the current console output mode has been independently verified by an
authorized engineer, the caller may supply `known_output_mode="standard"` or
`known_output_mode="more"`. Without this argument the driver uses the upstream
mode probe and refuses to guess. The legacy fork forced "more" even when the
mode could not be determined. Do not migrate existing restricted-account
callers until they have selected and validated the correct device type.

Example, with the device address and credentials provided separately by the
caller's existing secure configuration:

```python
connection = ConnectHandler(
    **verified_device_parameters,
    device_type="fortinet_ibmcloud",
    known_output_mode="standard",
)
```

Only use a known mode when it has been verified. A supplied "more" mode
authorizes the normal upstream console-setting change to "standard" and its
restoration at disconnect; the restricted role must be allowed to perform
those commands. No mode-setting commands are sent if the known mode is
"standard". A failed probe is not silently treated as any particular mode.
Validate actual CLI permissions and command results in a lab before deploy.

Unlike the old custom branch, this driver never changes process-wide SSH
algorithm preferences or forces legacy key exchange algorithms. Caller-supplied
Paramiko restrictions still apply. Modern algorithm compatibility must be
verified before deployment; do not enable weak algorithms simply to make a
connection succeed.

The candidate requires Python 3.11 or newer, as does upstream 4.8. The original
fork's Python 3.9/3.10 callers must remain on a tested legacy build or upgrade
their runtime before migration. This is a draft candidate, not a new release.

## Dependency selection

Use the locked Paramiko 5 runtime. The optional legacy Paramiko 4 group and
optional parser stack are not cleared for deployment: the dependency audit of
the current upstream lock found known advisories in Paramiko 4, and the
parser group's python-engineio, python-socketio, and setuptools. The solver
could not upgrade those parser packages within the existing constraints.
The candidate updates the default development group's docutils pin to 0.23.1.
Do not select the optional groups until a separate dependency review clears
them.

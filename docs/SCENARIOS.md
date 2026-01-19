# Threat Scenarios

These scenarios are meant for analysis and detection practice. They are not attack instructions.

1) Credential stuffing on SSH
- Indicators: repeated Cowrie login failures from the same source IP.
- Expected alerts: brute_force_ssh

2) Post-auth discovery
- Indicators: successful Cowrie login followed by commands like `uname`, `id`, `whoami`, `ls`.
- Expected alerts: post_auth_discovery

3) Service probing
- Indicators: Suricata alerts for scan signatures, short flows across many ports.
- Expected alerts: recon_scan

4) Web enumeration
- Indicators: Zeek HTTP logs showing repeated requests to admin paths or sensitive files.
- Expected alerts: web_enum

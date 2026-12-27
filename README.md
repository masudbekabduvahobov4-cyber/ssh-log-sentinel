# ssh-log-sentinel

Lightweight Python CLI utility for detecting SSH brute-force patterns in Linux authentication logs (`auth.log`) and exporting structured JSON summaries for SOC/incident triage.

## Features
- Parses failed password and invalid user SSH attempts via regex.
- Aggregates attempts per source IP and identifies top targeted usernames.
- Triggers threshold-based alerts and optional JSON report output.

## Usage
python3 analyzer.py sample_auth.log --threshold 5 --json-out report.json
## Remediation Guidance
- Disable password authentication in `/etc/ssh/sshd_config` (`PasswordAuthentication no`) and enforce SSH keys.
- Deploy `fail2ban` or rate-limiting at the firewall/edge layer.
- Forward `auth.log` telemetry to a centralized SIEM for correlation across hosts.

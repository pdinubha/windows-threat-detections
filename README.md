# windows-threat-detections

A small Python detection engine and a set of detection rules for Windows event logs. Each rule is mapped to a MITRE ATT&CK technique.

I tested the rules against a simulated intrusion: a password spray, a successful login on one account, an encoded PowerShell download, the account getting added to Administrators, a PsExec service install on a file server, and then the security log being cleared. I also ran them against a day of normal activity (457 events) to check for false positives.

## Rules

| ID | Detects | ATT&CK | Event IDs |
|---|---|---|---|
| R001 | Brute force against one account | T1110.001 | 4625 |
| R002 | Password spray from one IP | T1110.003 | 4625 |
| R003 | Successful login right after a spray | T1110.003, T1078 | 4625, 4624 |
| R004 | Encoded / obfuscated PowerShell | T1059.001, T1027 | 4688 |
| R005 | Account added to a privileged group | T1098 | 4728, 4732, 4756 |
| R006 | Suspicious service install (PsExec etc.) | T1543.003, T1569.002 | 7045 |
| R007 | Security log cleared | T1070.001 | 1102 |

Rules are YAML files in `rules/`. The format is loosely based on Sigma but much simpler. It supports three rule types:

- **match:** a single event that meets all the conditions
- **threshold:** N events, or N distinct values of a field, from the same source within a time window
- **sequence:** a threshold followed by a specific event from the same source

For R004, the engine also decodes the base64 PowerShell command and puts the decoded text in the alert.

## Usage

```
pip install -r requirements.txt
python -m detector.cli --events data/attack_scenario.jsonl
python -m detector.cli --events data/baseline_benign.jsonl
python -m pytest -q
```

The input is JSON lines with Windows event fields (`TimeCreated`, `EventID`, `Computer`, `TargetUserName`, `IpAddress`, `CommandLine`, and so on).

On the attack scenario, all 7 rules fire in the order the attack happened. On the benign baseline, none fire.

## Sample data

`generate_sample_data.py` builds both log files. They're synthetic, and the attacker IPs are from the RFC 5737 documentation ranges.

## Limitations

- The thresholds (10 failures in 5 minutes, 8 users in 10 minutes, and so on) are starting points and would need tuning on real logs.
- R004 is broad on purpose and will catch some legitimate admin scripts. Allowlisting by parent process would be the next step.
- Logs are processed in batch. It doesn't stream.

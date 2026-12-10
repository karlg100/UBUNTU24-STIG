# Audit-only isolation regression

Run `python3 test.py --role /path/to/role` only inside a disposable Ubuntu
24.04 container with Ansible and the required collections. Use `--expect-bug`
against the original role. The test executes the complete role with one APT
control selected and compares actual file changes. An audit-runner fixture
tests orchestration; this does not validate the real audit engine or STIG
compliance.

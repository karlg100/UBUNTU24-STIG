# Audit-copy regression

Run `python3 test.py --role /path/to/role --container disposable-target` on a
controller with Ansible and the `containers.podman` collection. The Ubuntu
24.04 target must be a disposable container with Python installed. Add
`--expect-bug` against the original role. Sources exist only inside the target,
so the test distinguishes target-side copy from controller-side fetch.

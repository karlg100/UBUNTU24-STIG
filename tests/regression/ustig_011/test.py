#!/usr/bin/env python3
"""Execute only in a disposable Ubuntu 24.04 container."""
import argparse
import json
import os
import pathlib
import re
import subprocess

import yaml

parser = argparse.ArgumentParser()
parser.add_argument('--role', required=True)
parser.add_argument('--expect-bug', action='store_true')
args = parser.parse_args()
role = pathlib.Path(args.role).resolve()
assert pathlib.Path('/run/.containerenv').exists() or pathlib.Path('/.dockerenv').exists()
work = pathlib.Path('/tmp/ustig-011-fixture')
audit = work / 'audit'
(audit / 'vars').mkdir(parents=True, exist_ok=True)
runner = audit / 'run_audit.sh'
runner.write_text('''#!/bin/bash
set -eu
out=''; vars=''
while getopts "v:f:m:o:g:" arg; do
 case "$arg" in o) out=$OPTARG;; v) vars=$OPTARG;; esac
done
test -f "$vars"
printf 'orchestration fixture only\\nCount: 1, Failed: 0\\n' > "$out"
''')
runner.chmod(0o755)


def walk(tasks):
    for task in tasks:
        yield task
        for key in ['block', 'rescue', 'always']:
            yield from walk(task.get(key, []))


tasks = yaml.safe_load((role / 'tasks/Cat3/UBTU24-300xxx.yml').read_text())
control = next(t for t in tasks if 'UBTU-24-300001' in t.get('name', ''))
managed = None
for task in walk([control]):
    config = task.get('ansible.builtin.lineinfile', {})
    if 'AllowUnauthenticated' in str(config.get('line', '')):
        path = config.get('path', '')
        if path.startswith('/') and '{{' not in path:
            managed = pathlib.Path(path)
assert managed is not None, 'Locate actual role-managed APT file'
insecure = 'APT::Get::AllowUnauthenticated \"true\";\n'
secure = 'APT::Get::AllowUnauthenticated \"false\";\n'

variables = {}
for file in (role / 'defaults').rglob('*.yml'):
    for key in (yaml.safe_load(file.read_text()) or {}):
        if re.fullmatch(r'ubtu24stig_\d+', key):
            variables[key] = False
variables.update(
    audit_only=True, run_audit=False, setup_audit=False, fetch_audit_output=False,
    ubtu24stig_cat1=False, ubtu24stig_cat2=False, ubtu24stig_cat3=True,
    ubtu24stig_300001=True, ubtu24stig_discover_int_uid=False,
    create_benchmark_facts=False, skip_reboot=True,
    audit_conf_dir=str(audit), audit_vars_path=str(audit / 'vars/fixture.yml'),
    audit_bin='/bin/true', audit_format='documentation',
    pre_audit_outfile=str(work / 'pre.documentation'),
    post_audit_outfile=str(work / 'post.documentation'),
)
# Leave one hardware control at its role default so the generated audit vars
# prove that read-only container discovery applied its exclusion first.
variables.pop('ubtu24stig_600030', None)
play = work / 'play.yml'
play.write_text(yaml.safe_dump([{
    'hosts': 'localhost', 'connection': 'local', 'gather_facts': True,
    'roles': [str(role)],
}]))


def run(name, extra=None, flags=None):
    varfile = work / 'vars.json'
    varfile.write_text(json.dumps({**variables, **(extra or {})}))
    command = ['ansible-playbook', '-i', 'localhost,', str(play), '-e', '@' + str(varfile)]
    result = subprocess.run(
        command + (flags or []), text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, env={**os.environ, 'ANSIBLE_NOCOLOR': '1'},
    )
    (work / (name + '.log')).write_text(result.stdout)
    print(json.dumps({'case': name, 'rc': result.returncode,
                      'managed_contents': managed.read_text(),
                      'audit_exists': (work / 'pre.documentation').exists()}), flush=True)
    if result.returncode:
        print(result.stdout[-5000:], flush=True)
    return result


def reset():
    managed.write_text(insecure)
    for file in ['pre.documentation', 'post.documentation']:
        (work / file).unlink(missing_ok=True)


reset()
result = run('audit-only-tagged', flags=['--tags', 'UBTU-24-300001'])
assert result.returncode == 0
if args.expect_bug:
    assert managed.read_text() == secure, 'Original did not reproduce remediation'
    assert not (work / 'pre.documentation').exists(), 'Original unexpectedly audited'
    print('REPRODUCED: audit-only ran real APT remediation without auditing')
else:
    assert managed.read_text() == insecure, 'Audit-only remediated APT'
    assert (work / 'pre.documentation').exists(), 'Audit fixture did not run'
    rendered = yaml.safe_load((audit / 'vars/fixture.yml').read_text())
    assert rendered['ubtu24stig_600030'] is False
    reset()
    result = run('audit-only-repeat')
    assert result.returncode == 0 and managed.read_text() == insecure
    assert (work / 'pre.documentation').exists()
    reset()
    result = run('audit-only-check', flags=['--check'])
    assert result.returncode == 0 and managed.read_text() == insecure
    assert not (work / 'pre.documentation').exists()
    reset()
    result = run('skip-always-defense', flags=['--tags', 'UBTU-24-300001', '--skip-tags', 'always'])
    assert result.returncode == 0 and managed.read_text() == insecure
    reset()
    result = run('missing-binary', {'audit_bin': '/no-such-audit-binary'})
    assert result.returncode != 0 and managed.read_text() == insecure
    runner.rename(audit / 'runner.saved')
    reset()
    result = run('missing-runner')
    assert result.returncode != 0 and managed.read_text() == insecure
    (audit / 'runner.saved').rename(runner)
    reset()
    result = run('normal-remediation', {'audit_only': False}, ['--tags', 'UBTU-24-300001'])
    assert result.returncode == 0 and managed.read_text() == secure
    result = run('normal-idempotence', {'audit_only': False}, ['--tags', 'UBTU-24-300001'])
    assert result.returncode == 0 and re.search(r'changed=0\b', result.stdout)
    reset()
    result = run('before-and-after-audit', {'audit_only': False, 'run_audit': True},
                 ['--tags', 'UBTU-24-300001'])
    assert result.returncode == 0 and managed.read_text() == secure
    assert (work / 'pre.documentation').exists() and (work / 'post.documentation').exists()
    print('PASS: audit-only isolation, missing assets, tags, check mode and normal remediation')

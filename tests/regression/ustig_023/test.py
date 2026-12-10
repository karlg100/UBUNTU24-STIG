#!/usr/bin/env python3
"""Run on a controller with an explicitly supplied disposable Podman target."""
import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile

import yaml

parser = argparse.ArgumentParser()
parser.add_argument('--role', required=True)
parser.add_argument('--container', required=True)
parser.add_argument('--expect-bug', action='store_true')
args = parser.parse_args()
role = pathlib.Path(args.role).resolve()
target = args.container
remote = '/tmp/ustig023-' + target
assert not pathlib.Path(remote).exists(), 'Remote source must not exist on the controller'
work = pathlib.Path(os.environ.get('STIG_TEST_OUTPUT') or tempfile.mkdtemp(prefix='ustig023-controller-'))
work.mkdir(parents=True, exist_ok=True)


def podman(*command):
    return subprocess.run(['podman', 'exec', target, *command], check=True,
                          text=True, stdout=subprocess.PIPE).stdout


def fixture(post=True):
    code = f'''import pathlib, shutil
p=pathlib.Path({remote!r})
if p.exists(): shutil.rmtree(p)
(p/'copies').mkdir(parents=True)
(p/'pre.txt').write_text('remote-only pre audit\\n')
if {post!r}: (p/'post.txt').write_text('remote-only post audit\\n')
'''
    podman('python3', '-c', code)


inventory = work / 'inventory.yml'
inventory.write_text(yaml.safe_dump({'all': {'hosts': {target: {
    'ansible_connection': 'containers.podman.podman',
    'ansible_python_interpreter': '/usr/bin/python3', 'ansible_become': False,
}}}}))
play = work / 'play.yml'
play.write_text(yaml.safe_dump([{'hosts': 'all', 'gather_facts': False, 'tasks': [{
    'name': 'Execute actual role audit collection',
    'ansible.builtin.import_role': {'name': str(role), 'tasks_from': 'fetch_audit_output.yml'},
}, {'name': 'Expose collection result for regression diagnostics',
    'ansible.builtin.debug': {'var': 'discovered_audit_copy_state'}}]}]))
variables = {'audit_output_collection_method': 'copy', 'audit_only': False,
             'pre_audit_outfile': remote + '/pre.txt',
             'post_audit_outfile': remote + '/post.txt',
             'audit_output_destination': remote + '/copies/'}


def run(name, extra=None, flags=None):
    varfile = work / 'vars.json'
    varfile.write_text(json.dumps({**variables, **(extra or {})}))
    result = subprocess.run(
        ['ansible-playbook', '-i', str(inventory), str(play), '-e', '@' + str(varfile)] + (flags or []),
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env={**os.environ, 'ANSIBLE_NOCOLOR': '1'},
    )
    (work / (name + '.log')).write_text(result.stdout)
    print(json.dumps({'case': name, 'rc': result.returncode, 'log': str(work / (name + '.log'))}), flush=True)
    if result.returncode or args.expect_bug:
        print(result.stdout[-6000:], flush=True)
    return result


def copies():
    return json.loads(podman('python3', '-c',
        f'import pathlib,json;print(json.dumps({{p.name:p.read_text() for p in pathlib.Path({remote!r}+"/copies").iterdir()}}))'))


fixture()
result = run('copy-remote-only-sources')
if args.expect_bug:
    assert result.returncode == 0 and not copies()
    assert 'Could not find or access' in result.stdout
    # A controller mirror reaches the separate module-argument defect.
    mirror = pathlib.Path(remote)
    mirror.mkdir()
    try:
        for file in ['pre.txt', 'post.txt']:
            (mirror / file).write_text('controller mirror fixture\n')
        result = run('unsupported-flat-argument')
        assert result.returncode == 0 and not copies()
        assert 'Unsupported parameters' in result.stdout and 'flat' in result.stdout
    finally:
        shutil.rmtree(mirror)
    print('REPRODUCED: controller-source lookup and unsupported flat argument are both suppressed')
else:
    assert result.returncode == 0
    assert copies() == {'pre.txt': 'remote-only pre audit\n', 'post.txt': 'remote-only post audit\n'}
    result = run('idempotent-copy')
    assert result.returncode == 0 and re.search(r'changed=0\b', result.stdout)
    assert 'Warning!!' not in result.stdout
    fixture(post=False)
    result = run('audit-only-pre-scan', {'audit_only': True})
    assert result.returncode == 0 and copies() == {'pre.txt': 'remote-only pre audit\n'}
    fixture()
    for suffix in ['new-with-slash/', 'new-without-slash']:
        destination = remote + '/' + suffix
        result = run('missing-destination-' + suffix.rstrip('/'), {'audit_output_destination': destination})
        assert result.returncode == 0
        contents = json.loads(podman('python3', '-c',
            f'import pathlib,json;print(json.dumps({{p.name:p.read_text() for p in pathlib.Path({destination!r}).iterdir()}}))'))
        assert contents == {'pre.txt': 'remote-only pre audit\n', 'post.txt': 'remote-only post audit\n'}
    file_destination = remote + '/existing-file'
    podman('python3', '-c', f'import pathlib;pathlib.Path({file_destination!r}).write_text("preserve me")')
    result = run('refuse-file-destination', {'audit_output_destination': file_destination})
    assert result.returncode != 0
    assert podman('cat', file_destination) == 'preserve me'
    fixture()
    result = run('copy-check-mode', flags=['--check'])
    assert result.returncode == 0 and not copies()
    result = run('disabled-copy', {'audit_output_collection_method': 'none'})
    assert result.returncode == 0 and not copies()
    podman('rm', remote + '/pre.txt')
    result = run('missing-source-is-fatal')
    assert result.returncode != 0
    fixture()
    fetched = work / 'fetched'
    fetched.mkdir()
    result = run('fetch-controller-semantics', {
        'audit_output_collection_method': 'fetch',
        'audit_output_destination': str(fetched) + '/',
    })
    assert result.returncode == 0
    assert (fetched / 'pre.txt').read_text() == 'remote-only pre audit\n'
    assert (fetched / 'post.txt').read_text() == 'remote-only post audit\n'
    print('PASS: remote copy, audit-only scans, idempotence, check mode, missing sources and fetch')

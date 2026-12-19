#!/usr/bin/env python3
"""Install the built deb/rpm in clean containers of common distributions and run the agent.

Only on fresh GitHub-hosted runners with Docker. No enrollment and no network calls: the
agent prints its version, collects local measurements and refuses `install` for packages.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
    raise SystemExit('This test only runs on fresh GitHub-hosted runners')

DEB = ['debian:12', 'debian:13', 'ubuntu:22.04', 'ubuntu:24.04']
RPM = ['almalinux:9', 'fedora:latest', 'opensuse/leap:latest']
CHECKS = (
    'test "$(od-agent-service --version)" = "od-agent-service {version}"\n'
    'od-agent-service security >/dev/null\n'
    'test -f /usr/lib/systemd/system/od-agent.service\n'
    'od-agent-service install --dry-run 2>&1 | grep -q "deb/rpm package"\n'
)
SCRIPTS = {
    'deb': 'set -eu\ndpkg -i /dist/{package}\n' + CHECKS + 'dpkg -r opendirectory-agent\n! test -e /usr/lib/opendirectory/od-agent-service\n',
    # Unsigned until #52: some distributions (current Fedora) reject unsigned rpm by default.
    # Only that exact refusal falls back to --nosignature, and the report records it.
    'rpm': ('set -eu\nif ! rpm -i /dist/{package} 2>/tmp/rpm.err; then\n'
            '  grep -q "no signature" /tmp/rpm.err || {{ cat /tmp/rpm.err; exit 1; }}\n'
            '  echo UNSIGNED_REJECTED\n  rpm -i --nosignature /dist/{package}\nfi\n'
            + CHECKS + 'rpm -e opendirectory-agent\n! test -e /usr/lib/opendirectory/od-agent-service\n'),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dist', required=True, type=pathlib.Path)
    parser.add_argument('--report', required=True, type=pathlib.Path)
    args = parser.parse_args()
    version = re.search(r'^version = "([0-9]+\.[0-9]+\.[0-9]+)"',
                        (pathlib.Path(__file__).resolve().parents[1] / 'Cargo.toml').read_text(), re.M).group(1)
    packages = {'deb': sorted(args.dist.glob('*.deb')), 'rpm': sorted(args.dist.glob('*.rpm'))}
    if len(packages['deb']) != 1 or len(packages['rpm']) != 1:
        raise SystemExit('Expected exactly one .deb and one .rpm in ' + str(args.dist))
    results = []
    for kind, images in (('deb', DEB), ('rpm', RPM)):
        script = SCRIPTS[kind].format(package=packages[kind][0].name, version=version)
        for image in images:
            run = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '-v', f'{args.dist.resolve()}:/dist:ro',
                                  image, 'sh', '-c', script], capture_output=True, text=True, timeout=600)
            ok = run.returncode == 0
            note = 'unsigned package rejected by default; installed with --nosignature' if 'UNSIGNED_REJECTED' in run.stdout else None
            results.append({'image': image, 'package': kind, 'passed': ok, 'note': note})
            print(f"{'PASS' if ok else 'FAIL'} {image} ({kind})" + (f' – {note}' if note else ''))
            if not ok:
                print(run.stdout[-2000:] + run.stderr[-2000:])
    args.report.write_text(json.dumps({'version': version, 'results': results}, indent=2) + '\n')
    if not all(r['passed'] for r in results):
        sys.exit(1)


if __name__ == '__main__':
    main()

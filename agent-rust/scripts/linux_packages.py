#!/usr/bin/env python3
"""Build .deb and .rpm packages for one verified, statically linked Linux agent.

The package installs the binary to /usr/lib/opendirectory, a /usr/bin symlink and its own
systemd unit. Maintainer scripts never enroll the device and never enable the service: the
unit starts only after `od-agent-service enroll` and `systemctl enable --now od-agent.service`.
"""
import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import tempfile

from package import ROOT, TARGETS, identity

NAME = 'opendirectory-agent'
EXECUTABLE = 'usr/lib/opendirectory/od-agent-service'
LINK = 'usr/bin/od-agent-service'
UNIT = 'usr/lib/systemd/system/od-agent.service'
DOC = 'usr/share/doc/opendirectory-agent/README.md'
HOMEPAGE = 'https://github.com/Chregu12/OpenDirectory'
MAINTAINER = 'OpenDirectory Contributors <noreply@github.com>'
SUMMARY = 'OpenDirectory device agent'
DESCRIPTION = ('Reports inventory and security state of this device to OpenDirectory. '
               'The service starts only after enrollment: run "od-agent-service --server-url '
               'https://YOUR-SERVER enroll", then "systemctl enable --now od-agent.service".')
DEB_ARCH = {'x86_64': 'amd64', 'aarch64': 'arm64'}
LINUX_TARGETS = {t for t, (platform, _) in TARGETS.items() if platform == 'linux'}

# Same service settings as `od-agent-service install` (src/installation.rs), but for the
# packaged path, and it waits for the enrollment file instead of restarting in a loop.
UNIT_TEXT = """[Unit]
Description=OpenDirectory device agent
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/opendirectory/agent.json

[Service]
Type=simple
ExecStart=/usr/lib/opendirectory/od-agent-service --config-path /etc/opendirectory/agent.json run
Restart=always
RestartSec=10
UMask=0077

[Install]
WantedBy=multi-user.target
"""

SYSTEMD = '[ -d /run/systemd/system ]'
DEB_SCRIPTS = {
    'postinst': f"""#!/bin/sh
set -e
if [ "$1" = configure ] && {SYSTEMD}; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [ -n "$2" ]; then systemctl try-restart od-agent.service >/dev/null 2>&1 || true; fi
fi
exit 0
""",
    'prerm': f"""#!/bin/sh
set -e
if [ "$1" = remove ] && {SYSTEMD}; then
  systemctl disable --now od-agent.service >/dev/null 2>&1 || true
fi
exit 0
""",
    'postrm': f"""#!/bin/sh
set -e
if {SYSTEMD}; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
exit 0
""",
}
RPM_SCRIPTS = f"""%post
if {SYSTEMD}; then
  systemctl daemon-reload >/dev/null 2>&1 || :
fi

%preun
if [ "$1" -eq 0 ] && {SYSTEMD}; then
  systemctl disable --now od-agent.service >/dev/null 2>&1 || :
fi

%postun
if {SYSTEMD}; then
  systemctl daemon-reload >/dev/null 2>&1 || :
  if [ "$1" -ge 1 ]; then systemctl try-restart od-agent.service >/dev/null 2>&1 || :; fi
fi
"""


def version():
    return re.search(r'\nversion = "([0-9]+\.[0-9]+\.[0-9]+)"', (ROOT / 'Cargo.toml').read_text()).group(1)


def stage(root: pathlib.Path, raw: bytes, epoch: int) -> None:
    """Write the package payload tree below root (no maintainer metadata)."""
    files = {EXECUTABLE: (raw, 0o755), UNIT: (UNIT_TEXT.encode(), 0o644),
             DOC: ((ROOT / 'PACKAGE-README.md').read_bytes(), 0o644)}
    for relative, (data, mode) in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
    link = root / LINK
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to('../lib/opendirectory/od-agent-service')
    for path in sorted(root.rglob('*'), reverse=True):
        os.utime(path, (epoch, epoch), follow_symlinks=False)


def deb_control(ver: str, architecture: str, installed_kib: int) -> str:
    return (f"Package: {NAME}\nVersion: {ver}\nArchitecture: {DEB_ARCH[architecture]}\nMaintainer: {MAINTAINER}\n"
            f"Installed-Size: {installed_kib}\nSection: admin\nPriority: optional\nHomepage: {HOMEPAGE}\n"
            f"Description: {SUMMARY}\n {DESCRIPTION}\n")


def rpm_spec(ver: str, architecture: str, payload: pathlib.Path) -> str:
    return f"""%global debug_package %{{nil}}
%global __os_install_post %{{nil}}
%define _build_id_links none
%define use_source_date_epoch_as_buildtime 1
%define clamp_mtime_to_source_date_epoch 1
%define _buildhost reproducible
Name: {NAME}
Version: {ver}
Release: 1
Summary: {SUMMARY}
License: MIT
URL: {HOMEPAGE}
BuildArch: {architecture}
AutoReqProv: no

%description
{DESCRIPTION}

%install
mkdir -p %{{buildroot}}
cp -a {payload}/. %{{buildroot}}/

%files
%defattr(-,root,root,-)
%dir /usr/lib/opendirectory
/{EXECUTABLE}
/{LINK}
/{UNIT}
%dir /usr/share/doc/opendirectory-agent
/{DOC}

{RPM_SCRIPTS}"""


def run(command: list[str], env: dict) -> None:
    result = subprocess.run(command, env=env, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"{command[0]} failed:\n{(result.stdout + result.stderr)[-3000:]}")


def checksum(path: pathlib.Path) -> None:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    (path.parent / (path.name + '.sha256')).write_text(f'{digest}  {path.name}\n')


def build(binary: pathlib.Path, target: str, output: pathlib.Path, epoch: int) -> list[pathlib.Path]:
    if target not in LINUX_TARGETS:
        raise ValueError('Linux packages are built only for the static musl targets')
    raw = binary.read_bytes()
    architecture = TARGETS[target][1]
    if identity(raw) != ('linux', architecture):
        raise ValueError('Binary architecture/platform does not match package target')
    ver = version()
    output.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, 'SOURCE_DATE_EPOCH': str(epoch)}
    built = []
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory)
        deb_root = work / 'deb'
        stage(deb_root, raw, epoch)
        installed_kib = -(-sum(p.lstat().st_size for p in deb_root.rglob('*')
                               if p.is_file() and not p.is_symlink()) // 1024)
        meta = deb_root / 'DEBIAN'
        meta.mkdir()
        (meta / 'control').write_text(deb_control(ver, architecture, installed_kib))
        for name, text in DEB_SCRIPTS.items():
            (meta / name).write_text(text)
            (meta / name).chmod(0o755)
        for path in [meta, *meta.iterdir()]:
            os.utime(path, (epoch, epoch))
        deb = output / f'{NAME}_{ver}_{DEB_ARCH[architecture]}.deb'
        run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', str(deb_root), str(deb)], env)
        built.append(deb)

        payload = work / 'rpm-payload'
        stage(payload, raw, epoch)
        topdir = work / 'rpmbuild'
        spec = work / f'{NAME}.spec'
        spec.write_text(rpm_spec(ver, architecture, payload))
        run(['rpmbuild', '-bb', '--target', architecture, '--define', f'_topdir {topdir}',
             '--define', f'_rpmdir {work / "rpms"}', '--define', '_rpmfilename %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm',
             str(spec)], env)
        rpm = output / f'{NAME}-{ver}-1.{architecture}.rpm'
        shutil.copyfile(work / 'rpms' / rpm.name, rpm)
        built.append(rpm)
    for path in built:
        checksum(path)
    return built


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=pathlib.Path)
    parser.add_argument('--target', required=True, choices=sorted(LINUX_TARGETS))
    parser.add_argument('--output', type=pathlib.Path, default=ROOT / 'dist')
    parser.add_argument('--epoch', type=int, required=True)
    args = parser.parse_args()
    for path in build(args.binary, args.target, args.output, args.epoch):
        print(path)

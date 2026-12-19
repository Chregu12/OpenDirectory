import os, pathlib, platform, shutil, struct, subprocess, tempfile, unittest

import linux_packages as lp


def elf(machine=62):
    data = bytearray(64)
    data[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<H', data, 18, machine)
    return bytes(data)


class LinuxPackageTests(unittest.TestCase):
    def test_only_static_linux_targets_are_packaged(self):
        self.assertEqual(lp.LINUX_TARGETS, {'x86_64-unknown-linux-musl', 'aarch64-unknown-linux-musl'})
        with tempfile.TemporaryDirectory() as directory:
            binary = pathlib.Path(directory) / 'agent'
            binary.write_bytes(elf())
            with self.assertRaises(ValueError):
                lp.build(binary, 'x86_64-apple-darwin', pathlib.Path(directory) / 'out', 1700000000)
            with self.assertRaises(ValueError):  # x86_64 binary labelled as aarch64
                lp.build(binary, 'aarch64-unknown-linux-musl', pathlib.Path(directory) / 'out', 1700000000)

    @unittest.skipIf(os.name == 'nt', 'symlinks need POSIX')
    def test_payload_layout_and_unit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            lp.stage(root, elf(), 1700000000)
            self.assertEqual((root / lp.EXECUTABLE).stat().st_mode & 0o777, 0o755)
            self.assertEqual(os.readlink(root / lp.LINK), '../lib/opendirectory/od-agent-service')
            unit = (root / lp.UNIT).read_text()
            self.assertIn('ExecStart=/usr/lib/opendirectory/od-agent-service --config-path /etc/opendirectory/agent.json run', unit)
            self.assertIn('ConditionPathExists=/etc/opendirectory/agent.json', unit)
            self.assertIn('UMask=0077', unit)
            self.assertEqual(int((root / lp.UNIT).stat().st_mtime), 1700000000)

    def test_maintainer_scripts_never_enroll_or_enable(self):
        texts = list(lp.DEB_SCRIPTS.values()) + [lp.RPM_SCRIPTS]
        for text in texts:
            self.assertNotIn('enroll', text)
            self.assertNotIn('enable --now', text.replace('disable --now', ''))
        self.assertIn('disable --now od-agent.service', lp.DEB_SCRIPTS['prerm'])

    @unittest.skipUnless(shutil.which('dpkg-deb') and shutil.which('rpmbuild') and shutil.which('rpm'),
                         'dpkg-deb and rpmbuild are only on the Linux build hosts')
    def test_deb_and_rpm_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            binary = root / 'agent'
            # rpmbuild only builds for the host architecture
            machine, target, deb_arch = {'aarch64': (183, 'aarch64-unknown-linux-musl', 'arm64'),
                                         'arm64': (183, 'aarch64-unknown-linux-musl', 'arm64')}.get(
                platform.machine(), (62, 'x86_64-unknown-linux-musl', 'amd64'))
            binary.write_bytes(elf(machine))
            deb, rpm = lp.build(binary, target, root / 'out', 1700000000)
            listing = subprocess.run(['dpkg-deb', '--contents', str(deb)], capture_output=True, text=True, check=True).stdout
            for path in (lp.EXECUTABLE, lp.LINK, lp.UNIT):
                self.assertIn('./' + path, listing)
            self.assertIn('root/root', listing)
            fields = subprocess.run(['dpkg-deb', '--field', str(deb), 'Package', 'Architecture'], capture_output=True, text=True, check=True).stdout
            self.assertIn('opendirectory-agent', fields)
            self.assertIn(deb_arch, fields)
            files = subprocess.run(['rpm', '-qlp', str(rpm)], capture_output=True, text=True, check=True).stdout.split()
            self.assertTrue({'/' + lp.EXECUTABLE, '/' + lp.LINK, '/' + lp.UNIT} <= set(files))
            requires = subprocess.run(['rpm', '-qp', '--requires', str(rpm)], capture_output=True, text=True, check=True).stdout
            self.assertNotIn('libssl', requires)
            self.assertNotIn('libc.so', requires)
            self.assertTrue((root / 'out' / (deb.name + '.sha256')).exists())
            self.assertTrue((root / 'out' / (rpm.name + '.sha256')).exists())


if __name__ == '__main__':
    unittest.main()

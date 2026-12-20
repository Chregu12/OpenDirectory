import { execFileSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

// CommonJS helper used by the legacy server (index.js); not part of the TS build.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const sambaSsh = require('../../legacy-samba-ssh');

/**
 * Run `command` in a real POSIX shell where `program` is a stub executable on PATH that
 * prints its arguments NUL-separated. Returns the argv the program would have received.
 */
function argvSeenBy(program: string, command: string): string[] {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stub-'));
  try {
    const stub = path.join(dir, program);
    fs.writeFileSync(stub, '#!/bin/sh\nfor a in "$@"; do printf \'%s\\0\' "$a"; done\n', { mode: 0o755 });
    const out = execFileSync('sh', ['-c', command], {
      cwd: dir,
      env: { ...process.env, PATH: `${dir}:${process.env.PATH}` },
    }).toString();
    expect(fs.existsSync(path.join(dir, 'PWNED'))).toBe(false);
    return out.split('\0').slice(0, -1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const HOSTILE = [
  `$(touch PWNED)`,
  '`touch PWNED`',
  `'; touch PWNED; '`,
  `"; touch PWNED; "`,
  'a b\tc',
  'Richtlinie «Büro» 100%',
];

describe('legacy-samba-ssh: shQuote', () => {
  let cwd: string;
  beforeEach(() => { cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'shq-')); });
  afterEach(() => { fs.rmSync(cwd, { recursive: true, force: true }); });

  it.each(HOSTILE)('passes %p through the shell unchanged and never executes it', (value) => {
    const out = execFileSync('sh', ['-c', `printf '%s' ${sambaSsh.shQuote(value)}`], { cwd }).toString();
    expect(out).toBe(value);
    expect(fs.existsSync(path.join(cwd, 'PWNED'))).toBe(false);
  });
});

describe('legacy-samba-ssh: remote command builders', () => {
  const user = 'Administrator';
  const pass = `p'w"$(id)%x`;

  it('gpoCreate keeps a hostile policy name as one literal argument', () => {
    for (const name of HOSTILE) {
      expect(argvSeenBy('samba-tool', sambaSsh.remote.gpoCreate(name, user, pass)))
        .toEqual(['gpo', 'create', name, '-U', `${user}%${pass}`]);
    }
  });

  it('gpoDelete and gpoLink quote GUID, DN and credentials', () => {
    const guid = '{31B2F340-016D-11D2-945F-00C04FB984F9}';
    expect(argvSeenBy('samba-tool', sambaSsh.remote.gpoDelete(guid, user, pass)))
      .toEqual(['gpo', 'del', guid, '-U', `${user}%${pass}`]);
    expect(argvSeenBy('samba-tool', sambaSsh.remote.gpoLink('DC=corp,DC=example,DC=ch', guid, user, pass)))
      .toEqual(['gpo', 'link', 'DC=corp,DC=example,DC=ch', guid, '-U', `${user}%${pass}`]);
  });

  it('mkdirs keeps paths with spaces intact', () => {
    const paths = ['/var/lib/samba/sysvol/corp.example.ch/Policies/{X}/Machine/Microsoft/Windows NT/SecEdit', '/tmp/a b'];
    expect(argvSeenBy('mkdir', sambaSsh.remote.mkdirs(paths))).toEqual(['-p', ...paths]);
  });

  it('ldbModify quotes both paths', () => {
    const cmd = sambaSsh.remote.ldbModify('/var/lib/samba/private/sam.ldb', '/tmp/od ldif.ldif');
    const script = `ldbmodify() { printf 'ldb:%s|' "$@"; }; rm() { printf 'rm:%s|' "$@"; }; ${cmd}`;
    expect(execFileSync('sh', ['-c', script]).toString())
      .toBe('ldb:-H|ldb:/var/lib/samba/private/sam.ldb|ldb:/tmp/od ldif.ldif|rm:-f|rm:/tmp/od ldif.ldif|');
  });
});

describe('legacy-samba-ssh: createSshRunner', () => {
  const calls: Array<[string, string[]]> = [];
  const execFile = jest.fn(async (file: string, args: string[]) => { calls.push([file, args]); return { stdout: '', stderr: '' }; });
  beforeEach(() => { calls.length = 0; });

  it('calls ssh without a shell, with "--" before the destination', async () => {
    const runner = sambaSsh.createSshRunner({ execFile, keyPath: '/etc/ssh/samba_key', user: 'root' });
    await runner.ssh('10.0.0.5', 'samba-tool gpo listall');
    const [file, args] = calls[0];
    expect(file).toBe('ssh');
    expect(args.slice(-3)).toEqual(['--', 'root@10.0.0.5', 'samba-tool gpo listall']);
    expect(args).toContain('StrictHostKeyChecking=accept-new');
    expect(args).not.toContain('StrictHostKeyChecking=no');
  });

  it('pins the host key when a known_hosts file is configured', async () => {
    const runner = sambaSsh.createSshRunner({ execFile, keyPath: 'k', user: 'svc-gpo', knownHostsFile: '/etc/ssh/known_hosts' });
    await runner.scp('/tmp/f', 'dc01.corp.example.ch', '/var/lib/samba/sysvol/x/GPT.INI');
    const [file, args] = calls[0];
    expect(file).toBe('scp');
    expect(args).toEqual(expect.arrayContaining(['UserKnownHostsFile=/etc/ssh/known_hosts', 'StrictHostKeyChecking=yes']));
    expect(args.slice(-3)).toEqual(['--', '/tmp/f', 'svc-gpo@dc01.corp.example.ch:/var/lib/samba/sysvol/x/GPT.INI']);
  });

  it.each(['-oProxyCommand=sh', '10.0.0.5; id', '$(id)', 'host name', ''])('rejects host %p', async (host) => {
    const runner = sambaSsh.createSshRunner({ execFile, keyPath: 'k', user: 'root' });
    expect(() => runner.ssh(host, 'true')).toThrow('Ungültiger DC-Host');
    expect(execFile).not.toHaveBeenCalledWith('ssh', expect.anything());
  });
});

describe('legacy-samba-ssh: validation', () => {
  it('accepts a typical configuration and empty values', () => {
    expect(sambaSsh.validateAdConfig({ dc_ip: '192.168.10.5', domain: 'corp.example.ch', admin_user: 'Administrator' })).toEqual([]);
    expect(sambaSsh.validateAdConfig({ dc_ip: 'dc01.corp.example.ch', domain: 'ad.local', admin_user: 'svc gpo' })).toEqual([]);
    expect(sambaSsh.validateAdConfig({ dc_ip: 'fd00::10' })).toEqual([]);
    expect(sambaSsh.validateAdConfig({})).toEqual([]);
  });

  it.each([
    [{ dc_ip: '10.0.0.1; id' }, 'dc_ip'],
    [{ dc_ip: '-oProxyCommand=sh' }, 'dc_ip'],
    [{ dc_ip: '$(id)' }, 'dc_ip'],
    [{ domain: 'corp' }, 'domain'],
    [{ domain: 'corp.example.ch; id' }, 'domain'],
    [{ admin_user: 'admin%secret' }, 'admin_user'],
    [{ admin_user: '-x' }, 'admin_user'],
    [{ admin_user: 'a\nb' }, 'admin_user'],
  ])('rejects %p', (input, field) => {
    const errors = sambaSsh.validateAdConfig(input);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toMatch(new RegExp(`^${field}:`));
  });

  it('checks SYSVOL paths and GPO GUIDs', () => {
    expect(sambaSsh.isSafeSysvolPath('Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf')).toBe(true);
    expect(sambaSsh.isSafeSysvolPath('User/Preferences/Drives/Drives.xml')).toBe(true);
    for (const bad of ['../etc/passwd', '/etc/passwd', 'Machine/$(id)', 'Machine/"x"', 'Machine//x', '-r', '']) {
      expect(sambaSsh.isSafeSysvolPath(bad)).toBe(false);
    }
    expect(sambaSsh.isGpoGuid('{31B2F340-016D-11D2-945F-00C04FB984F9}')).toBe(true);
    expect(sambaSsh.isGpoGuid("{31B2F340-016D-11D2-945F-00C04FB984F9}' ; id")).toBe(false);
  });
});

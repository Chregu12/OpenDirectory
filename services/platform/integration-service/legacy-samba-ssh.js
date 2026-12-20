'use strict';
// ---------------------------------------------------------------------------
// Shell-safe helpers for the legacy Samba GPO deployment in index.js.
//
// Background (see #21): deploySambaGPO used to build `ssh`/`scp` command lines
// as strings for child_process.exec. Values from ad_config (dc_ip, domain,
// admin_user) and the policy name were interpolated into those strings, so
// they could break out of the quoting both in the local shell (inside the
// JSON.stringify double quotes, $(...) and backticks are expanded) and in the
// remote shell on the DC.
//
// This module removes the local shell entirely (execFile with an argv array
// and `--` before the destination) and quotes every value that ends up in the
// remote command with POSIX single quotes. Inputs that are used as host names,
// DNS names or SYSVOL paths are validated as well (defence in depth, and so
// that a value can never be parsed as an ssh/scp option).
// ---------------------------------------------------------------------------

const net = require('net');

/** Quote a value for a POSIX shell: wraps in single quotes, escapes embedded ones. */
function shQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

/** RFC 1123 host name (single label allowed). */
function isHostname(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 253) return false;
  return value.split('.').every((label) => LABEL.test(label));
}

/** IPv4/IPv6 literal or host name. Never starts with '-' (cannot be read as an option). */
function isHost(value) {
  return typeof value === 'string' && (net.isIP(value) !== 0 || isHostname(value));
}

/** DNS domain with at least two labels, e.g. "corp.example.ch". */
function isDomainName(value) {
  return isHostname(value) && value.includes('.');
}

/**
 * Account name for samba-tool -U. Everything is single-quoted later; we only reject
 * what changes the meaning of -U 'user%password' or could be read as an option.
 */
function isAdminUser(value) {
  return typeof value === 'string'
    && value.length > 0 && value.length <= 128
    && !value.startsWith('-')
    && !value.includes('%')
    && !/[\x00-\x1f\x7f]/.test(value);
}

const GPO_GUID = /^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$/;

function isGpoGuid(value) {
  return typeof value === 'string' && GPO_GUID.test(value);
}

const SYSVOL_SEGMENT = /^[A-Za-z0-9 ._{}()-]+$/;

/** Relative SYSVOL path such as "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf". */
function isSafeSysvolPath(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 260) return false;
  if (value.startsWith('/') || value.startsWith('-')) return false;
  return value.split('/').every((s) => s !== '.' && s !== '..' && SYSVOL_SEGMENT.test(s));
}

/**
 * Validate the shell-relevant fields of PUT /api/ad/config.
 * Empty values are allowed (the table uses '' as "not configured").
 * @returns {string[]} list of German error messages; empty when valid
 */
function validateAdConfig({ dc_ip, domain, admin_user } = {}) {
  const errors = [];
  if (dc_ip && !isHost(dc_ip)) errors.push('dc_ip: ungültige IP-Adresse oder ungültiger Hostname');
  if (domain && !isDomainName(domain)) errors.push('domain: ungültiger DNS-Domänenname (z. B. corp.example.ch)');
  if (admin_user && !isAdminUser(admin_user)) {
    errors.push('admin_user: ungültiger Kontoname (kein «%», keine Steuerzeichen, nicht mit «-» beginnend)');
  }
  return errors;
}

/**
 * ssh/scp runner without a local shell.
 * @param {object} o
 * @param {Function} o.execFile   promisified child_process.execFile (injectable for tests)
 * @param {string}   o.keyPath    private key file
 * @param {string}   o.user       remote user
 * @param {string}  [o.knownHostsFile] pinned known_hosts file; enables StrictHostKeyChecking=yes
 */
function createSshRunner({ execFile, keyPath, user, knownHostsFile }) {
  const base = ['-i', keyPath, '-o', 'ConnectTimeout=10', '-o', 'BatchMode=yes'];
  if (knownHostsFile) {
    base.push('-o', `UserKnownHostsFile=${knownHostsFile}`, '-o', 'StrictHostKeyChecking=yes');
  } else {
    // Trust on first use instead of "no": a changed host key is rejected.
    base.push('-o', 'StrictHostKeyChecking=accept-new');
  }
  const destination = (host) => {
    if (!isHost(host)) throw new Error('Ungültiger DC-Host');
    if (!isAdminUser(user) || user.includes('@')) throw new Error('Ungültiger SSH-Benutzer');
    return `${user}@${host}`;
  };
  return {
    sshArgs: base,
    ssh: (host, remoteCommand) => execFile('ssh', [...base, '--', destination(host), remoteCommand]),
    scp: (localPath, host, remotePath) =>
      execFile('scp', [...base, '--', localPath, `${destination(host)}:${remotePath}`]),
  };
}

/** Remote command builders; every interpolated value is single-quoted. */
const remote = {
  creds: (user, password) => `-U ${shQuote(`${user}%${password}`)}`,
  gpoDelete: (guid, user, password) =>
    `samba-tool gpo del ${shQuote(guid)} ${remote.creds(user, password)} 2>/dev/null || true`,
  gpoCreate: (name, user, password) =>
    `samba-tool gpo create ${shQuote(name)} ${remote.creds(user, password)}`,
  mkdirs: (paths) => `mkdir -p ${paths.map(shQuote).join(' ')}`,
  gpoLink: (dn, guid, user, password) =>
    `samba-tool gpo link ${shQuote(dn)} ${shQuote(guid)} ${remote.creds(user, password)} 2>/dev/null || true`,
  ldbModify: (samLdb, file) =>
    `ldbmodify -H ${shQuote(samLdb)} ${shQuote(file)} 2>/dev/null; rm -f ${shQuote(file)}`,
};

module.exports = {
  shQuote,
  isHost,
  isHostname,
  isDomainName,
  isAdminUser,
  isGpoGuid,
  isSafeSysvolPath,
  validateAdConfig,
  createSshRunner,
  remote,
};

'use strict';

const mockQuery = jest.fn().mockResolvedValue({ rows: [], rowCount: 0 });
jest.mock('pg', () => ({
  Pool: class {
    query(...args) { return mockQuery(...args); }
    async connect() { return { query: this.query, release() {} }; }
  },
}));

const { Packet } = require('dns2');
const DNSManager = require('../services/dnsManager');

const records = [
  { name: 'corp.test', type: 'A', value: '10.0.0.1', ttl: 60, zone_name: 'corp.test' },
  { name: '@', type: 'MX', value: 'mail.corp.test', priority: 5, ttl: 60, zone_name: 'corp.test' },
  { name: 'www', type: 'CNAME', value: 'corp.test', ttl: 60, zone_name: 'corp.test' },
  { name: 'a.deep.corp.test', type: 'AAAA', value: 'fd00::1', ttl: 60, zone_name: 'corp.test' },
];

let manager;
beforeEach(async () => {
  mockQuery.mockImplementation(async (sql) =>
    ({ rows: /FROM dns_records r/.test(sql) ? records : [], rowCount: 0 }));
  manager = new DNSManager();
  manager.logger.silent = true;
  manager.forwardQuery = jest.fn();
  await manager.loadZones();
});

// Round-trips through the wire format, as a real client would see it.
async function ask(name, type) {
  const request = new Packet();
  request.header.id = 7;
  request.questions.push({ name, type: Packet.TYPE[type], class: Packet.CLASS.IN });
  return Packet.parse((await manager.respond(Packet.parse(request.toBuffer()), '127.0.0.1')).toBuffer());
}

test('answers from its own zone, ignoring case', async () => {
  const response = await ask('CORP.test', 'A');
  expect(response.header.rcode).toBe(0);
  expect(response.answers).toEqual([expect.objectContaining({ address: '10.0.0.1', ttl: 60 })]);
});

test('resolves @ records and follows a CNAME', async () => {
  expect((await ask('corp.test', 'MX')).answers[0]).toMatchObject({ exchange: 'mail.corp.test', priority: 5 });
  const { answers } = await ask('www.corp.test', 'A');
  expect(answers[0].domain).toBe('corp.test');
  expect(answers[1].address).toBe('10.0.0.1');
});

test('separates unknown names from names without that type, and never forwards them', async () => {
  expect((await ask('nope.corp.test', 'A')).header.rcode).toBe(Packet.RCODE.NXDOMAIN);
  expect((await ask('corp.test', 'TXT')).header.rcode).toBe(Packet.RCODE.NOERROR);
  expect((await ask('deep.corp.test', 'A')).header.rcode).toBe(Packet.RCODE.NOERROR);
  expect(manager.forwardQuery).not.toHaveBeenCalled();
});

test('forwards other names, including ones that merely end in the same letters', async () => {
  manager.forwardQuery.mockResolvedValue([{ name: 'notcorp.test', type: 'A', ttl: 30, address: '192.0.2.9' }]);
  expect((await ask('notcorp.test', 'A')).answers[0].address).toBe('192.0.2.9');
});

test.each([
  ['ENOTFOUND', 'NXDOMAIN'], ['ENODATA', 'NOERROR'], ['ETIMEOUT', 'SERVFAIL'], ['ENOTIMP', 'NOTIMP'],
])('maps forwarder error %s to %s', async (code, rcode) => {
  manager.forwardQuery.mockRejectedValue(Object.assign(new Error(code), { code }));
  expect((await ask('example.org', 'A')).header.rcode).toBe(Packet.RCODE[rcode]);
});

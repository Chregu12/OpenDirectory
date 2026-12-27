'use strict';

process.env.EVENT_BUS_TRANSPORT = 'memory';
process.env.WEBSOCKET_PORT = '0';

jest.mock('pg', () => ({
  Pool: class {
    async query() { return { rows: [], rowCount: 0 }; }
    async connect() { return { query: this.query, release() {} }; }
    on() {}
  },
}));

const { service } = require('../index');
const NetworkMonitor = require('../services/networkMonitor');

const names = ['ENABLE_DNS_SERVER', 'ENABLE_NETWORK_MONITORING', 'ENABLE_NETWORK_DISCOVERY', 'MONITORING_WORKER'];
let startDns;
let startMonitoring;

beforeEach(() => {
  names.forEach((name) => delete process.env[name]);
  service.networkMonitor = undefined;
  startDns = jest.spyOn(service.dnsManager, 'startDNSServer').mockResolvedValue();
  startMonitoring = jest.spyOn(NetworkMonitor.prototype, 'startMonitoring').mockResolvedValue();
});
afterEach(() => jest.restoreAllMocks());
afterAll(() => service.wss.close());

test.each([undefined, 'false'])('DNS and monitoring stay off for %p', (value) => {
  if (value) names.slice(0, 2).forEach((name) => { process.env[name] = value; });
  service.startBackgroundServices();
  expect(startDns).not.toHaveBeenCalled();
  expect(startMonitoring).not.toHaveBeenCalled();
});

test('DNS and monitoring start when turned on', () => {
  names.slice(0, 2).forEach((name) => { process.env[name] = 'true'; });
  service.startBackgroundServices();
  expect(startDns).toHaveBeenCalledTimes(1);
  expect(startMonitoring).toHaveBeenCalledTimes(1);
});

test('only the monitoring worker monitors', () => {
  process.env.ENABLE_NETWORK_MONITORING = 'true';
  process.env.MONITORING_WORKER = 'false';
  service.startBackgroundServices();
  expect(startMonitoring).not.toHaveBeenCalled();
});

test('network discovery is refused when turned off', async () => {
  process.env.ENABLE_NETWORK_DISCOVERY = 'false';
  const discover = jest.spyOn(service.networkDiscovery, 'discoverDevices');
  const ws = { send: jest.fn() };
  await service.handleNetworkDiscovery(ws, { subnet: '192.0.2.0/24' }, '1');
  expect(discover).not.toHaveBeenCalled();
  expect(ws.send.mock.calls[0][0]).toContain('ENABLE_NETWORK_DISCOVERY');

  const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
  await service.performNetworkScan({}, res);
  expect(res.status).toHaveBeenCalledWith(503);
});

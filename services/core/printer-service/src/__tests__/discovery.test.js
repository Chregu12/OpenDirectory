'use strict';

const net = require('net');
const PrinterDiscoveryService = require('../services/discovery');

describe('automatic discovery switch', () => {
  const original = process.env.ENABLE_PRINTER_DISCOVERY;
  let discovery;

  beforeEach(() => {
    discovery = new PrinterDiscoveryService();
    discovery.logger.silent = true;
    discovery.discoverPrinters = jest.fn().mockResolvedValue([]);
  });

  afterEach(() => {
    discovery.stopAutoDiscovery();
    if (original === undefined) delete process.env.ENABLE_PRINTER_DISCOVERY;
    else process.env.ENABLE_PRINTER_DISCOVERY = original;
  });

  test.each([undefined, '', 'false'])('stays off for %p', (value) => {
    if (value === undefined) delete process.env.ENABLE_PRINTER_DISCOVERY;
    else process.env.ENABLE_PRINTER_DISCOVERY = value;
    discovery.startAutoDiscovery();
    expect(discovery.discoverPrinters).not.toHaveBeenCalled();
    expect(discovery.autoDiscoveryInterval).toBeNull();
  });

  test('runs when set to true', () => {
    process.env.ENABLE_PRINTER_DISCOVERY = 'true';
    discovery.startAutoDiscovery();
    expect(discovery.discoverPrinters).toHaveBeenCalledWith('all');
    expect(discovery.autoDiscoveryInterval).not.toBeNull();
  });
});

test('an IPP scan connects to port 631 only, never to raw print ports', async () => {
  const connect = jest.spyOn(net.Socket.prototype, 'connect').mockImplementation(function () {
    process.nextTick(() => this.emit('error', new Error('unreachable')));
    return this;
  });
  try {
    await new PrinterDiscoveryService().discoverIPP('192.0.2.0/24', 1000);
    expect(connect).toHaveBeenCalled();
    expect(new Set(connect.mock.calls.map(([port]) => port))).toEqual(new Set([631]));
  } finally {
    connect.mockRestore();
  }
});

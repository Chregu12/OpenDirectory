'use strict';

const requireScanning = require('../middleware/requireScanning');

afterEach(() => { delete process.env.ENABLE_SCANNING; });

test.each([[undefined, true], ['true', true], ['false', false]])('ENABLE_SCANNING=%p allows scanning: %p', (value, allowed) => {
  if (value) process.env.ENABLE_SCANNING = value;
  const next = jest.fn();
  const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
  requireScanning({}, res, next);
  expect(next).toHaveBeenCalledTimes(allowed ? 1 : 0);
  if (!allowed) expect(res.status).toHaveBeenCalledWith(503);
});

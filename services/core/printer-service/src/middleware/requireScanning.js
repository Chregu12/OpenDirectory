'use strict';

module.exports = function requireScanning(req, res, next) {
  if (process.env.ENABLE_SCANNING !== 'false') return next();
  res.status(503).json({ error: 'Scanning is turned off (ENABLE_SCANNING)' });
};

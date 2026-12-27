const dns2 = require('dns2');
const { Pool } = require('pg');
const winston = require('winston');
const { v4: uuidv4 } = require('uuid');
const EventEmitter = require('events');
const { Resolver } = require('dns').promises;
const { initDb } = require('../db');

const { Packet } = dns2;
const TYPE_NAMES = Object.fromEntries(
  Object.entries(Packet.TYPE).map(([name, number]) => [number, name])
);
const RELOAD_INTERVAL_MS = 30000;

const withoutDot = (name) => name.replace(/\.$/, '').toLowerCase();

// Records are stored either relative to their zone ('www', '@') or as full names.
function fullName(record, zoneName) {
  const name = withoutDot(record.name);
  if (name === '@') return zoneName;
  return name === zoneName || name.endsWith(`.${zoneName}`) ? name : `${name}.${zoneName}`;
}

class DNSManager extends EventEmitter {
  constructor() {
    super();
    
    this.logger = winston.createLogger({
      level: 'info',
      format: winston.format.simple(),
      transports: [new winston.transports.Console()]
    });
    
    this.db = new Pool({
      connectionString: process.env.DATABASE_URL || 'postgres://opendirectory:changeme@localhost/network'
    });
    
    this.dnsServer = null;
    this.zones = new Map();
    this.reloadTimer = null;
    this.dohServer = null;
    this.forwarders = process.env.DNS_FORWARDERS?.split(',') || ['8.8.8.8', '8.8.4.4'];
    // Own resolver: dns.setServers() would redirect every lookup in this process.
    this.resolver = new Resolver({ timeout: 2000, tries: 2 });
    this.resolver.setServers(this.forwarders);
    
    this.ready = this.initDatabase();
  }

  async initDatabase() {
    try {
      // The migration also creates dns_records, so it has to run first.
      await initDb();
      await this.db.query(`
        SELECT pg_advisory_xact_lock(hashtextextended('network-managers', 0));

        CREATE TABLE IF NOT EXISTS dns_zones (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          name VARCHAR(255) UNIQUE NOT NULL,
          type VARCHAR(50) DEFAULT 'master',
          ttl INTEGER DEFAULT 3600,
          serial BIGINT DEFAULT 1,
          refresh INTEGER DEFAULT 28800,
          retry INTEGER DEFAULT 7200,
          expire INTEGER DEFAULT 604800,
          minimum INTEGER DEFAULT 86400,
          primary_ns VARCHAR(255),
          admin_email VARCHAR(255),
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS dns_records (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          zone_id UUID REFERENCES dns_zones(id) ON DELETE CASCADE,
          name VARCHAR(255) NOT NULL,
          type VARCHAR(10) NOT NULL,
          value TEXT NOT NULL,
          ttl INTEGER DEFAULT 3600,
          priority INTEGER,
          weight INTEGER,
          port INTEGER,
          flags INTEGER,
          tag VARCHAR(255),
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        ALTER TABLE dns_records
          ADD COLUMN IF NOT EXISTS zone_id UUID REFERENCES dns_zones(id) ON DELETE CASCADE,
          ADD COLUMN IF NOT EXISTS zone VARCHAR(255),
          ADD COLUMN IF NOT EXISTS priority INTEGER,
          ADD COLUMN IF NOT EXISTS weight INTEGER,
          ADD COLUMN IF NOT EXISTS port INTEGER,
          ADD COLUMN IF NOT EXISTS flags INTEGER,
          ADD COLUMN IF NOT EXISTS tag VARCHAR(255);

        CREATE TABLE IF NOT EXISTS dns_query_log (
          id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          query_name VARCHAR(255),
          query_type VARCHAR(10),
          client_ip VARCHAR(45),
          response_code INTEGER,
          response_time INTEGER,
          timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE INDEX IF NOT EXISTS idx_dns_records_zone ON dns_records(zone_id);
        CREATE INDEX IF NOT EXISTS idx_dns_records_name ON dns_records(name);
        CREATE INDEX IF NOT EXISTS idx_dns_query_log_time ON dns_query_log(timestamp);
      `);
      
      this.logger.info('DNS database initialized');
      await this.loadZones();
    } catch (error) {
      this.logger.error('Database initialization error:', error);
    }
  }

  async startDNSServer() {
    await this.ready; // loads the zones

    const port = Number(process.env.DNS_PORT || 53);
    this.dnsServer = dns2.createServer({
      udp: true,
      tcp: true,
      handle: async (request, send, client) => {
        send(await this.respond(request, client?.address || client?.remoteAddress));
      }
    });
    this.dnsServer.on('error', (error) => this.logger.error('DNS server error:', error));
    this.dnsServer.on('requestError', (error) => this.logger.warn(`Invalid DNS request: ${error.message}`));

    // Records can change through the API of another worker, so reload regularly.
    this.reloadTimer = setInterval(() => this.loadZones(), RELOAD_INTERVAL_MS);
    this.reloadTimer.unref();

    this.dnsServer.listening.then(() => this.logger.info(`DNS server listening on port ${port}`));
    this.dnsServer.listen({
      udp: { port, address: '0.0.0.0' },
      tcp: { port, address: '0.0.0.0' }
    });

    this.startDoHServer();
  }

  startDoHServer() {
    // DNS-over-HTTPS implementation for modern clients
    const express = require('express');
    const dohApp = express();

    dohApp.use(express.raw({ type: 'application/dns-message' }));

    dohApp.post('/dns-query', async (req, res) => {
      let request;
      try {
        request = Packet.parse(req.body);
      } catch (error) {
        return res.status(400).send('Bad Request');
      }
      const response = await this.respond(request, req.ip);
      res.set('Content-Type', 'application/dns-message');
      res.send(response.toBuffer());
    });

    const dohPort = process.env.DOH_PORT || 8053;
    this.dohServer = dohApp.listen(dohPort, () => {
      this.logger.info(`DNS-over-HTTPS server started on port ${dohPort}`);
    });
    this.dohServer.on('error', (error) => this.logger.error('DNS-over-HTTPS server error:', error));
  }

  // Build the reply to a DNS request: own zones first, then the forwarders.
  async respond(request, clientIp) {
    const response = Packet.createResponseFromRequest(request);
    response.header.ra = 1;
    const [question] = request.questions;
    if (!question) {
      response.header.rcode = Packet.RCODE.FORMERR;
      return response;
    }

    const { name } = question;
    const type = TYPE_NAMES[question.type];
    this.logQuery(name, type || String(question.type), clientIp);

    try {
      const local = this.lookupLocal(name, type);
      if (local) {
        response.header.aa = 1;
        response.answers.push(...local.answers.map((answer) => this.toWire(answer)));
        if (!local.exists) response.header.rcode = Packet.RCODE.NXDOMAIN;
      } else {
        const answers = await this.forwardQuery(name, type);
        response.answers.push(...answers.map((answer) => this.toWire(answer)));
      }
    } catch (error) {
      response.answers = [];
      if (error.code === 'ENOTFOUND') {
        response.header.rcode = Packet.RCODE.NXDOMAIN;
      } else if (error.code === 'ENOTIMP') {
        response.header.rcode = Packet.RCODE.NOTIMP;
      } else if (error.code !== 'ENODATA') {
        this.logger.warn(`DNS query for ${name} failed: ${error.message}`);
        response.header.rcode = Packet.RCODE.SERVFAIL;
      }
    }
    return response;
  }

  toWire(answer) {
    return { ...answer, type: Packet.TYPE[answer.type], class: Packet.CLASS.IN };
  }

  async loadZones() {
    try {
      const { rows: zones } = await this.db.query('SELECT * FROM dns_zones');
      const { rows: records } = await this.db.query(`
        SELECT r.*, COALESCE(z.name, r.zone) AS zone_name
        FROM dns_records r
        LEFT JOIN dns_zones z ON z.id = r.zone_id
      `);

      const loaded = new Map(zones.map((zone) => [withoutDot(zone.name), { ...zone, records: [] }]));
      for (const record of records) {
        if (!record.zone_name) continue;
        const name = withoutDot(record.zone_name);
        if (!loaded.has(name)) loaded.set(name, { name, records: [] });
        loaded.get(name).records.push(record);
      }

      if (loaded.size !== this.zones.size) this.logger.info(`Loaded ${loaded.size} DNS zones`);
      this.zones = loaded;
    } catch (error) {
      this.logger.error('Load zones error:', error);
    }
  }

  async createZone(name, type = 'master', ttl = 3600, initialRecords = []) {
    try {
      const result = await this.db.query(`
        INSERT INTO dns_zones (name, type, ttl, primary_ns, admin_email)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING *
      `, [
        name,
        type,
        ttl,
        `ns1.${name}`,
        `admin@${name}`
      ]);
      
      const zone = result.rows[0];
      
      // Add default SOA and NS records
      await this.addRecord(zone.id, {
        name: '@',
        type: 'SOA',
        value: `${zone.primary_ns} ${zone.admin_email} ${zone.serial} ${zone.refresh} ${zone.retry} ${zone.expire} ${zone.minimum}`
      });
      
      await this.addRecord(zone.id, {
        name: '@',
        type: 'NS',
        value: zone.primary_ns
      });
      
      // Add initial records
      for (const record of initialRecords) {
        await this.addRecord(zone.id, record);
      }
      
      // Reload zones
      await this.loadZones();
      
      this.emit('zone:created', zone);
      return zone;
    } catch (error) {
      this.logger.error('Create zone error:', error);
      throw error;
    }
  }

  async deleteZone(zoneId) {
    try {
      await this.db.query('DELETE FROM dns_zones WHERE id = $1', [zoneId]);
      await this.loadZones();
      this.emit('zone:deleted', zoneId);
      return true;
    } catch (error) {
      this.logger.error('Delete zone error:', error);
      throw error;
    }
  }

  async addRecord(zoneId, record) {
    try {
      // Validate record type
      const validTypes = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'PTR', 'NS', 'SOA', 'CAA'];
      if (!validTypes.includes(record.type)) {
        throw new Error(`Invalid record type: ${record.type}`);
      }
      
      const result = await this.db.query(`
        INSERT INTO dns_records (zone_id, zone, name, type, value, ttl, priority, weight, port)
        VALUES ($1, (SELECT name FROM dns_zones WHERE id = $1), $2, $3, $4, $5, $6, $7, $8)
        RETURNING *
      `, [
        zoneId,
        record.name,
        record.type,
        record.value,
        record.ttl || 3600,
        record.priority,
        record.weight,
        record.port
      ]);
      
      // Increment zone serial
      await this.incrementZoneSerial(zoneId);
      
      // Reload zones
      await this.loadZones();
      
      this.emit('record:added', result.rows[0]);
      return result.rows[0];
    } catch (error) {
      this.logger.error('Add record error:', error);
      throw error;
    }
  }

  async updateRecord(recordId, updates) {
    try {
      const fields = [];
      const values = [];
      let paramCount = 1;
      
      Object.entries(updates).forEach(([key, value]) => {
        if (key !== 'id' && key !== 'zone_id') {
          fields.push(`${key} = $${paramCount}`);
          values.push(value);
          paramCount++;
        }
      });
      
      fields.push('updated_at = CURRENT_TIMESTAMP');
      values.push(recordId);
      
      const result = await this.db.query(`
        UPDATE dns_records
        SET ${fields.join(', ')}
        WHERE id = $${paramCount}
        RETURNING zone_id
      `, values);
      
      if (result.rows.length > 0) {
        await this.incrementZoneSerial(result.rows[0].zone_id);
        await this.loadZones();
      }
      
      return true;
    } catch (error) {
      this.logger.error('Update record error:', error);
      throw error;
    }
  }

  async deleteRecord(zoneId, recordId) {
    try {
      await this.db.query(
        'DELETE FROM dns_records WHERE id = $1 AND zone_id = $2',
        [recordId, zoneId]
      );
      
      await this.incrementZoneSerial(zoneId);
      await this.loadZones();
      
      this.emit('record:deleted', recordId);
      return true;
    } catch (error) {
      this.logger.error('Delete record error:', error);
      throw error;
    }
  }

  async incrementZoneSerial(zoneId) {
    // Format: YYYYMMDDNN (date + revision number)
    const today = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    
    const result = await this.db.query(
      'SELECT serial FROM dns_zones WHERE id = $1',
      [zoneId]
    );
    
    let newSerial;
    const currentSerial = result.rows[0]?.serial || 0;
    const currentDate = Math.floor(currentSerial / 100);
    
    if (currentDate === parseInt(today)) {
      // Same day, increment revision
      newSerial = currentSerial + 1;
    } else {
      // New day, reset revision
      newSerial = parseInt(today + '01');
    }
    
    await this.db.query(
      'UPDATE dns_zones SET serial = $1 WHERE id = $2',
      [newSerial, zoneId]
    );
  }

  // Returns null when the name is in none of our zones. Otherwise `exists` tells
  // whether the name has any record, and `answers` holds the matching ones.
  lookupLocal(name, type, depth = 0) {
    const wanted = withoutDot(name);
    const zoneName = [...this.zones.keys()]
      .filter((zone) => wanted === zone || wanted.endsWith(`.${zone}`))
      .sort((a, b) => b.length - a.length)[0];
    if (!zoneName) return null;

    const records = this.zones.get(zoneName).records.filter((r) => fullName(r, zoneName) === wanted);
    const matching = records.filter((r) => r.type === type);
    if (matching.length > 0) {
      return { exists: true, answers: matching.map((r) => this.formatAnswer(wanted, type, r)) };
    }

    const cname = records.find((r) => r.type === 'CNAME');
    if (cname) {
      const target = depth < 8 ? this.lookupLocal(cname.value, type, depth + 1) : null;
      return {
        exists: true,
        answers: [this.formatAnswer(wanted, 'CNAME', cname), ...(target?.answers || [])]
      };
    }

    const isParent = this.zones.get(zoneName).records
      .some((r) => fullName(r, zoneName).endsWith(`.${wanted}`));
    return { exists: records.length > 0 || isParent || wanted === zoneName, answers: [] };
  }

  formatAnswer(name, type, record) {
    const answer = {
      name,
      type,
      class: 'IN',
      ttl: record.ttl,
      isAnswer: true
    };
    
    switch (type) {
      case 'A':
      case 'AAAA':
        answer.address = record.value;
        break;
      
      case 'CNAME':
      case 'PTR':
        answer.domain = record.value;
        break;

      case 'NS':
        answer.ns = record.value;
        break;

      case 'SOA': {
        const [primary, admin, serial, refresh, retry, expiration, minimum] = record.value.split(/\s+/);
        Object.assign(answer, {
          primary,
          admin: admin.replace('@', '.'),
          serial: Number(serial),
          refresh: Number(refresh),
          retry: Number(retry),
          expiration: Number(expiration),
          minimum: Number(minimum)
        });
        break;
      }

      case 'MX':
        answer.exchange = record.value;
        answer.priority = record.priority || 10;
        break;
      
      case 'TXT':
        answer.data = record.value;
        break;
      
      case 'SRV':
        const parts = record.value.split(' ');
        answer.priority = record.priority || 0;
        answer.weight = record.weight || 0;
        answer.port = record.port || parseInt(parts[0]);
        answer.target = parts[1] || parts[0];
        break;
      
      default:
        answer.data = record.value;
    }
    
    return answer;
  }

  // Rejects with the resolver's error code (ENOTFOUND, ENODATA, ETIMEOUT, ...).
  async forwardQuery(name, type) {
    const answer = (fields) => ({ name, type, ttl: 300, ...fields });

    switch (type) {
      case 'A':
        return (await this.resolver.resolve4(name, { ttl: true })).map(({ address, ttl }) => answer({ address, ttl }));
      case 'AAAA':
        return (await this.resolver.resolve6(name, { ttl: true })).map(({ address, ttl }) => answer({ address, ttl }));
      case 'CNAME':
        return (await this.resolver.resolveCname(name)).map((domain) => answer({ domain }));
      case 'PTR':
        return (await this.resolver.resolvePtr(name)).map((domain) => answer({ domain }));
      case 'NS':
        return (await this.resolver.resolveNs(name)).map((ns) => answer({ ns }));
      case 'MX':
        return (await this.resolver.resolveMx(name)).map(({ exchange, priority }) => answer({ exchange, priority }));
      case 'TXT':
        return (await this.resolver.resolveTxt(name)).map((data) => answer({ data }));
      case 'SRV':
        return (await this.resolver.resolveSrv(name)).map(({ name: target, port, priority, weight }) =>
          answer({ target, port, priority, weight }));
      default:
        throw Object.assign(new Error(`Forwarding ${type || 'this'} queries is not supported`), { code: 'ENOTIMP' });
    }
  }

  async logQuery(name, type, clientIp) {
    try {
      await this.db.query(`
        INSERT INTO dns_query_log (query_name, query_type, client_ip)
        VALUES ($1, $2, $3)
      `, [name, type, clientIp]);
    } catch (error) {
      // Don't fail on logging errors
      this.logger.warn('Query logging error:', error);
    }
  }

  async query(hostname, type = 'A') {
    const local = this.lookupLocal(hostname, type);
    if (local) return local.answers[0] || null;

    const answers = await this.forwardQuery(hostname, type).catch(() => []);
    return answers[0] || null;
  }

  async listZones() {
    const result = await this.db.query(`
      SELECT z.*, COUNT(r.id) as record_count
      FROM dns_zones z
      LEFT JOIN dns_records r ON z.id = r.zone_id
      GROUP BY z.id
      ORDER BY z.name
    `);
    
    return result.rows;
  }

  async getZoneRecords(zoneName) {
    const zone = this.zones.get(zoneName);
    
    if (!zone) {
      throw new Error('Zone not found');
    }
    
    return zone.records;
  }

  async getQueryStats(startDate, endDate) {
    const result = await this.db.query(`
      SELECT 
        DATE(timestamp) as date,
        COUNT(*) as total_queries,
        COUNT(DISTINCT client_ip) as unique_clients,
        query_type,
        AVG(response_time) as avg_response_time
      FROM dns_query_log
      WHERE timestamp >= $1 AND timestamp <= $2
      GROUP BY DATE(timestamp), query_type
      ORDER BY date DESC
    `, [startDate, endDate]);
    
    return result.rows;
  }

  async exportZone(zoneId) {
    const zone = await this.db.query(
      'SELECT * FROM dns_zones WHERE id = $1',
      [zoneId]
    );
    
    if (zone.rows.length === 0) {
      throw new Error('Zone not found');
    }
    
    const records = await this.db.query(
      'SELECT * FROM dns_records WHERE zone_id = $1 ORDER BY type, name',
      [zoneId]
    );
    
    // Generate BIND zone file format
    let zoneFile = `; Zone file for ${zone.rows[0].name}\n`;
    zoneFile += `$TTL ${zone.rows[0].ttl}\n`;
    zoneFile += `$ORIGIN ${zone.rows[0].name}.\n\n`;
    
    records.rows.forEach(record => {
      const name = record.name === '@' ? '@' : record.name;
      zoneFile += `${name}\t${record.ttl}\tIN\t${record.type}\t${record.value}\n`;
    });
    
    return zoneFile;
  }

  async importZone(zoneData, format = 'bind') {
    // Parse and import zone data
    // Implementation depends on format (BIND, JSON, etc.)
    this.logger.info(`Importing zone in ${format} format`);
    // TODO: Implement zone import
  }

  isHealthy() {
    return this.dnsServer && this.zones.size > 0;
  }

  // Added alongside the auth fix: src/index.js's circuit breaker setup does
  // `new CircuitBreaker(this.dnsManager.performOperation.bind(this.dnsManager), ...)`
  // unconditionally at construction time, and GET /health calls
  // getHealthStatus() unconditionally — neither method previously existed on
  // this class, so both would throw/degrade before this fix. The circuit
  // breaker built from performOperation is never actually `.fire()`d
  // anywhere in the codebase today, so this only needs to exist, not do
  // anything meaningful yet.
  async performOperation(...args) {
    return { ok: true, service: 'dns', args };
  }

  async getHealthStatus() {
    return { status: this.isHealthy() ? 'healthy' : 'degraded', zones: this.zones.size, serving: Boolean(this.dnsServer) };
  }

  async stop() {
    clearInterval(this.reloadTimer);
    this.dohServer?.close();
    if (this.dnsServer) {
      this.dnsServer.close();
      this.dnsServer = null;
      this.logger.info('DNS server stopped');
    }
  }
}

module.exports = DNSManager;
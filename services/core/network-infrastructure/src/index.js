const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const WebSocket = require('ws');
const EventEmitter = require('events');
const cluster = require('cluster');
const os = require('os');
const { promisify } = require('util');
const CircuitBreaker = require('opossum');
const rateLimit = require('express-rate-limit');
const compression = require('compression');
const ioredis = require('ioredis');
const { v4: uuidv4 } = require('uuid');
// ─── RabbitMQ Event Bus ───────────────────────────────────────────────────────
const EventBusClient = (() => {
  try { return require('@opendirectory/grpc-event-bus').EventBusClient; }
  catch (_) { return require('../../../../packages/grpc-event-bus/src').EventBusClient; }
})();
const _bus = new EventBusClient({ source: 'network-infrastructure' });
async function connectBus() { await _bus.connect(); }
function publish(routingKey, payload) { _bus.publish(routingKey, payload).catch(() => {}); }

const logger = require('./utils/logger');
const config = require('./utils/config');
const db = require('./db');
const { oidcAuth, requireAdmin } = require('./middleware/oidcAuth');

// Enhanced network management modules
const DNSManager = require('./services/dnsManager');
const DHCPManager = require('./services/dhcpManager');
const FileShareManager = require('./services/fileShareManager');
const NetworkDiscovery = require('./services/networkDiscovery');
const VLANManager = require('./services/vlanManager');
const FirewallManager = require('./services/firewallManager');
const VPNManager = require('./services/vpnManager');
const LoadBalancer = require('./services/loadBalancer');
const NetworkMonitoring = require('./services/networkMonitoring');
const NetworkMonitor = require('./services/networkMonitor');
const SecurityScanner = require('./services/securityScanner');
const BandwidthManager = require('./services/bandwidthManager');
const NetworkAnalytics = require('./services/networkAnalytics');
const PolicyEngine = require('./services/policyEngine');
const ComplianceManager = require('./services/complianceManager');

// Switches from config/settings.env. Discovery stays available unless it is
// turned off; servers and background jobs only start when turned on.
const discoveryEnabled = () => process.env.ENABLE_NETWORK_DISCOVERY !== 'false';
const DISCOVERY_OFF = 'Network discovery is turned off (ENABLE_NETWORK_DISCOVERY)';

class EnterpriseNetworkInfrastructureService extends EventEmitter {
  constructor() {
    super();
    
    this.app = express();
    this.server = null;
    this.wss = null;
    this.workers = new Map();
    this.redis = null;
    this.circuitBreakers = new Map();
    this.requestId = 0;
    
    // Enhanced network management services
    this.dnsManager = new DNSManager();
    this.dhcpManager = new DHCPManager();
    this.fileShareManager = new FileShareManager();
    this.networkDiscovery = new NetworkDiscovery();
    this.vlanManager = new VLANManager();
    this.firewallManager = new FirewallManager();
    this.vpnManager = new VPNManager();
    this.loadBalancer = new LoadBalancer();
    this.networkMonitoring = new NetworkMonitoring();
    this.securityScanner = new SecurityScanner();
    this.bandwidthManager = new BandwidthManager();
    this.networkAnalytics = new NetworkAnalytics();
    this.policyEngine = new PolicyEngine();
    this.complianceManager = new ComplianceManager();
    
    // Circuit breakers for resilience
    this.initializeCircuitBreakers();
    
    // Event handlers
    this.setupEventHandlers();
    
    // Initialize services
    this.initializeRedis();
    this.initializeMiddleware();
    this.initializeWebSocket();
    this.initializeRoutes();
  }
  
  initializeRedis() {
    this.redis = new ioredis({
      host: config.redis.host || 'localhost',
      port: config.redis.port || 6379,
      password: config.redis.password,
      retryDelayOnFailover: 100,
      maxRetriesPerRequest: 3,
      lazyConnect: true,
      // Without this, ioredis's default backoff reconnects forever against
      // an unreachable Redis (every audit-log write triggers a connection
      // attempt via lazyConnect). That's an unbounded timer the process
      // never lets go of — harmless in production (Redis is expected to
      // come back), but it keeps the event loop alive and hangs the e2e
      // test suite on shutdown. One failed attempt is enough to log and
      // move on; auditLog() already treats Redis as best-effort (.catch()).
      retryStrategy: () => null
    });
    
    this.redis.on('connect', () => {
      logger.info('🔌 Connected to Redis');
    });
    
    this.redis.on('error', (error) => {
      logger.error('❌ Redis connection error:', error);
    });
  }
  
  initializeCircuitBreakers() {
    const breakerOptions = {
      timeout: 3000,
      errorThresholdPercentage: 50,
      resetTimeout: 30000
    };
    
    this.circuitBreakers.set('dns', new CircuitBreaker(this.dnsManager.performOperation.bind(this.dnsManager), breakerOptions));
    this.circuitBreakers.set('dhcp', new CircuitBreaker(this.dhcpManager.performOperation.bind(this.dhcpManager), breakerOptions));
    this.circuitBreakers.set('fileShare', new CircuitBreaker(this.fileShareManager.performOperation.bind(this.fileShareManager), breakerOptions));
    this.circuitBreakers.set('firewall', new CircuitBreaker(this.firewallManager.performOperation.bind(this.firewallManager), breakerOptions));
    
    // Circuit breaker event handlers
    this.circuitBreakers.forEach((breaker, service) => {
      breaker.on('open', () => {
        logger.warn(`🔴 Circuit breaker OPEN for ${service}`);
        this.emit('circuitBreakerOpen', service);
      });
      
      breaker.on('halfOpen', () => {
        logger.info(`🟡 Circuit breaker HALF-OPEN for ${service}`);
        this.emit('circuitBreakerHalfOpen', service);
      });
      
      breaker.on('close', () => {
        logger.info(`🟢 Circuit breaker CLOSED for ${service}`);
        this.emit('circuitBreakerClosed', service);
      });
    });
  }

  initializeMiddleware() {
    // Security headers
    this.app.use(helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", "'unsafe-inline'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", "data:", "https:"],
          connectSrc: ["'self'", "ws:", "wss:"]
        }
      }
    }));
    
    // Compression
    this.app.use(compression());
    
    // CORS with enhanced configuration
    this.app.use(cors({
      origin: config.cors.allowedOrigins || ['http://localhost:3000'],
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-ID', 'X-Network-Zone']
    }));
    
    // Rate limiting
    const limiter = rateLimit({
      windowMs: 15 * 60 * 1000, // 15 minutes
      max: 1000, // limit each IP to 1000 requests per windowMs
      message: 'Too many requests from this IP',
      standardHeaders: true,
      legacyHeaders: false
    });
    this.app.use(limiter);
    
    // Body parsing with size limits
    this.app.use(express.json({ limit: '10mb' }));
    this.app.use(express.urlencoded({ extended: true, limit: '10mb' }));
    
    // Request ID and logging
    this.app.use((req, res, next) => {
      req.id = req.headers['x-request-id'] || this.generateRequestId();
      res.setHeader('X-Request-ID', req.id);
      
      const startTime = Date.now();
      res.on('finish', () => {
        const duration = Date.now() - startTime;
        logger.info(`${req.method} ${req.path} - ${res.statusCode}`, { 
          requestId: req.id, 
          ip: req.ip, 
          duration,
          userAgent: req.headers['user-agent']
        });
      });
      
      next();
    });
    
    // Network zone detection
    this.app.use(async (req, res, next) => {
      try {
        req.networkZone = await this.networkDiscovery.detectNetworkZone(req.ip);
        next();
      } catch (error) {
        logger.warn('Failed to detect network zone:', error);
        req.networkZone = 'unknown';
        next();
      }
    });

    // ── P0 auth fix ──────────────────────────────────────────────────────
    // This service previously had ZERO HTTP authentication on any of its
    // ~60 Express routes: DNS record/zone CRUD, DHCP lease/reservation/scope
    // CRUD, VLAN CRUD, firewall rule CRUD, SMB share CRUD, VPN/bandwidth/
    // load-balancer/policy/compliance endpoints — all reachable by anyone
    // who could reach the service on the network, with no Authorization
    // check at all (the only "auth" in this file was a WebSocket-level mock
    // token check in handleAuthentication()/validateAuthToken(), which never
    // covered the HTTP surface). Every route below now requires a verified
    // OIDC JWT (see src/middleware/oidcAuth.js), except:
    //   - GET /health: liveness/readiness probe (docker-compose healthcheck
    //     and integration-service's dashboard status check both call this
    //     with no credentials available).
    // No server-to-server internal-token bypass is configured — a repo-wide
    // audit found no service calling this API without a user's own JWT (see
    // oidcAuth.js's header comment for detail); the frontend's /api/network/*
    // calls go through the Next.js rewrite with the end user's Bearer token
    // attached. Read-only "discovery" routes (devices/topology/scan/trace)
    // were deliberately NOT added to skipPaths alongside /health: they
    // disclose live network topology and device inventory, which is
    // reconnaissance-grade information an unauthenticated caller must not
    // get for free.
    //
    // /metrics consistency check (repo-wide audit, see the sibling comment
    // on device-lifecycle/auto-remediation/graph-explorer/policy-simulator/
    // security-scanner's oidcAuth() mounts): this service has no Prometheus-
    // style `/metrics` route at all — GET /api/network/metrics below is a
    // business-data endpoint (live network metrics/stats), not a scrape
    // target, and correctly stays behind this same auth gate like every
    // other /api/network/* route. Nothing to add to skipPaths here.
    this.app.use(oidcAuth({ skipPaths: ['/health'] }));
  }

  initializeWebSocket() {
    // `?? 8081`, not `|| 8081`: WEBSOCKET_PORT=0 (OS-assigned free port,
    // used by the e2e test suite to avoid clashing with a real instance) is
    // a legitimate value that `||` would incorrectly discard as falsy.
    this.wss = new WebSocket.Server({
      port: config.websocket.port ?? 8081,
      verifyClient: this.verifyWebSocketClient.bind(this),
      perMessageDeflate: true,
      maxPayload: 1024 * 1024 // 1MB
    });
    
    this.wss.on('connection', (ws, req) => {
      ws.id = this.generateRequestId();
      ws.isAlive = true;
      ws.subscriptions = new Set();
      ws.networkZone = req.headers['x-network-zone'] || 'unknown';
      ws.authenticated = false;
      ws.permissions = [];
      ws.lastActivity = Date.now();
      
      logger.info('🔌 WebSocket client connected', { 
        clientId: ws.id, 
        ip: req.socket.remoteAddress,
        networkZone: ws.networkZone
      });
      
      ws.on('message', async (message) => {
        try {
          ws.lastActivity = Date.now();
          const data = JSON.parse(message);
          await this.handleWebSocketMessage(ws, data);
        } catch (error) {
          logger.error('❌ Invalid WebSocket message:', error, { clientId: ws.id });
          ws.send(JSON.stringify({ 
            error: 'Invalid message format',
            requestId: data?.requestId,
            timestamp: new Date().toISOString()
          }));
        }
      });
      
      ws.on('pong', () => {
        ws.isAlive = true;
      });
      
      ws.on('close', (code, reason) => {
        logger.info('🔌 WebSocket client disconnected', { 
          clientId: ws.id,
          code,
          reason: reason.toString()
        });
        this.cleanupClientSubscriptions(ws);
      });
      
      ws.on('error', (error) => {
        logger.error('❌ WebSocket error:', error, { clientId: ws.id });
      });
      
      // Send initial connection confirmation
      ws.send(JSON.stringify({
        type: 'connectionEstablished',
        clientId: ws.id,
        timestamp: new Date().toISOString(),
        capabilities: [
          'networkDiscovery',
          'dnsManagement',
          'dhcpManagement',
          'firewallManagement',
          'vpnManagement',
          'networkMonitoring',
          'securityScanning',
          'bandwidthManagement',
          'networkAnalytics',
          'policyEngine',
          'complianceReporting'
        ]
      }));
    });
    
    // Enhanced health check with activity monitoring
    // .unref() so this background timer never keeps the process (or an e2e
    // test's Node process) alive on its own — matches gracefulShutdown()'s
    // intent of a clean exit without needing every timer explicitly tracked
    // and cleared.
    setInterval(() => {
      const now = Date.now();
      this.wss.clients.forEach((ws) => {
        if (ws.isAlive === false) {
          logger.warn('⚠️ Terminating inactive WebSocket client', { clientId: ws.id });
          return ws.terminate();
        }

        // Check for inactive connections (30 minutes)
        if (now - ws.lastActivity > 30 * 60 * 1000) {
          logger.warn('⚠️ Terminating idle WebSocket client', { clientId: ws.id });
          return ws.terminate();
        }

        ws.isAlive = false;
        ws.ping();
      });
    }, 30000).unref();

    // Broadcast network status updates
    setInterval(() => {
      this.broadcastNetworkStatus();
    }, 60000).unref();
    
    logger.info(`🌐 Enhanced Network WebSocket server started on port ${config.websocket.port ?? 8081}`);
  }

  async handleWebSocketMessage(ws, message) {
    const { type, data, requestId } = message;
    
    try {
      // Authentication check for protected operations
      if (this.requiresAuth(type) && !ws.authenticated) {
        ws.send(JSON.stringify({
          error: 'Authentication required',
          requestId,
          timestamp: new Date().toISOString()
        }));
        return;
      }
      
      // Permission check
      if (this.requiresPermission(type) && !this.hasPermission(ws, type)) {
        ws.send(JSON.stringify({
          error: 'Insufficient permissions',
          requestId,
          requiredPermission: this.getRequiredPermission(type),
          timestamp: new Date().toISOString()
        }));
        return;
      }
      
      switch (type) {
        case 'authenticate':
          await this.handleAuthentication(ws, data, requestId);
          break;
          
        case 'subscribe':
          await this.handleSubscription(ws, data.subscription, data.options, requestId);
          break;
        
        case 'unsubscribe':
          await this.handleUnsubscription(ws, data.subscription, requestId);
          break;
        
        case 'networkScan':
          await this.handleNetworkScan(ws, data, requestId);
          break;
        
        case 'networkDiscovery':
          await this.handleNetworkDiscovery(ws, data, requestId);
          break;
        
        case 'dnsQuery':
          await this.handleDNSQuery(ws, data, requestId);
          break;
        
        case 'dnsManagement':
          await this.handleDNSManagement(ws, data, requestId);
          break;
        
        case 'dhcpLease':
          await this.handleDHCPLease(ws, data, requestId);
          break;
        
        case 'dhcpManagement':
          await this.handleDHCPManagement(ws, data, requestId);
          break;
        
        case 'firewallRule':
          await this.handleFirewallRule(ws, data, requestId);
          break;
        
        case 'vpnManagement':
          await this.handleVPNManagement(ws, data, requestId);
          break;
        
        case 'bandwidthControl':
          await this.handleBandwidthControl(ws, data, requestId);
          break;
        
        case 'securityScan':
          await this.handleSecurityScan(ws, data, requestId);
          break;
        
        case 'complianceCheck':
          await this.handleComplianceCheck(ws, data, requestId);
          break;
        
        case 'networkAnalytics':
          await this.handleNetworkAnalytics(ws, data, requestId);
          break;
        
        case 'policyApply':
          await this.handlePolicyApplication(ws, data, requestId);
          break;
        
        case 'getNetworkStatus':
          await this.sendNetworkStatus(ws, requestId);
          break;
        
        default:
          ws.send(JSON.stringify({
            error: 'Unknown message type',
            requestId,
            supportedTypes: [
              'authenticate', 'subscribe', 'unsubscribe', 'networkScan', 
              'networkDiscovery', 'dnsQuery', 'dnsManagement', 'dhcpLease', 
              'dhcpManagement', 'firewallRule', 'vpnManagement', 
              'bandwidthControl', 'securityScan', 'complianceCheck', 
              'networkAnalytics', 'policyApply', 'getNetworkStatus'
            ],
            timestamp: new Date().toISOString()
          }));
      }
    } catch (error) {
      logger.error('❌ WebSocket message handling error:', error, { clientId: ws.id, type });
      ws.send(JSON.stringify({
        error: 'Message processing failed',
        requestId,
        details: config.environment === 'development' ? error.message : 'Internal error',
        timestamp: new Date().toISOString()
      }));
    }
  }

  async handleAuthentication(ws, data, requestId) {
    try {
      const { token, clientType } = data;
      
      // Validate token (in real implementation, verify JWT or session token)
      const authResult = await this.validateAuthToken(token);
      
      if (authResult.valid) {
        ws.authenticated = true;
        ws.user = authResult.user;
        ws.permissions = authResult.permissions;
        ws.clientType = clientType;
        
        ws.send(JSON.stringify({
          type: 'authenticationResult',
          requestId,
          success: true,
          permissions: ws.permissions,
          timestamp: new Date().toISOString()
        }));
        
        logger.info('✅ WebSocket client authenticated', { 
          clientId: ws.id, 
          userId: ws.user?.id,
          permissions: ws.permissions.length
        });
      } else {
        ws.send(JSON.stringify({
          type: 'authenticationResult',
          requestId,
          success: false,
          error: 'Invalid authentication token',
          timestamp: new Date().toISOString()
        }));
      }
    } catch (error) {
      logger.error('❌ Authentication error:', error, { clientId: ws.id });
      ws.send(JSON.stringify({
        type: 'authenticationResult',
        requestId,
        success: false,
        error: 'Authentication failed',
        timestamp: new Date().toISOString()
      }));
    }
  }
  
  async handleNetworkScan(ws, data, requestId) {
    const { target, scanType = 'discovery', options = {} } = data;
    
    try {
      if (!discoveryEnabled()) throw new Error(DISCOVERY_OFF);
      const breaker = this.circuitBreakers.get('networkDiscovery') || 
        new CircuitBreaker(this.networkDiscovery.scan.bind(this.networkDiscovery));
      
      const result = await breaker.fire(target, scanType, options);
      
      ws.send(JSON.stringify({
        type: 'networkScanResult',
        requestId,
        data: result,
        timestamp: new Date().toISOString()
      }));
      
      // Log scan activity
      logger.info('🔍 Network scan completed', {
        clientId: ws.id,
        target,
        scanType,
        devicesFound: result.devices?.length || 0
      });
      
      // Broadcast scan update to subscribers
      this.broadcastToSubscribers('networkScan', {
        target,
        scanType,
        timestamp: new Date().toISOString(),
        devicesFound: result.devices?.length || 0
      });
      
    } catch (error) {
      logger.error('❌ Network scan failed:', error, { clientId: ws.id, target });
      ws.send(JSON.stringify({
        type: 'networkScanResult',
        requestId,
        error: 'Network scan failed',
        details: error.message,
        timestamp: new Date().toISOString()
      }));
    }
  }
  
  async handleNetworkDiscovery(ws, data, requestId) {
    try {
      if (!discoveryEnabled()) throw new Error(DISCOVERY_OFF);
      const { subnet, method = 'ping', deep = false } = data;
      
      const discoveryResult = await this.networkDiscovery.discoverDevices(subnet, {
        method,
        deep,
        timeout: 30000
      });
      
      ws.send(JSON.stringify({
        type: 'networkDiscoveryResult',
        requestId,
        data: discoveryResult,
        timestamp: new Date().toISOString()
      }));
      
      // Update network analytics
      await this.networkAnalytics.recordDiscoveryEvent({
        subnet,
        method,
        devicesFound: discoveryResult.devices.length,
        timestamp: new Date()
      });
      
    } catch (error) {
      logger.error('❌ Network discovery failed:', error);
      ws.send(JSON.stringify({
        type: 'networkDiscoveryResult',
        requestId,
        error: 'Network discovery failed',
        details: error.message,
        timestamp: new Date().toISOString()
      }));
    }
  }

  setupEventHandlers() {
    // DNS events
    this.dnsManager.on('recordCreated', (record) => {
      this.broadcast('dnsRecordCreated', record);
      this.auditLog('DNS_RECORD_CREATED', record);
      publish('network.dns.updated', { record, action: 'created' });
    });

    this.dnsManager.on('recordUpdated', (record) => {
      this.broadcast('dnsRecordUpdated', record);
      this.auditLog('DNS_RECORD_UPDATED', record);
      publish('network.dns.updated', { record, action: 'updated' });
    });
    
    this.dnsManager.on('recordDeleted', (recordId) => {
      this.broadcast('dnsRecordDeleted', { recordId });
      this.auditLog('DNS_RECORD_DELETED', { recordId });
    });
    
    // DHCP events
    this.dhcpManager.on('leaseAssigned', (lease) => {
      this.broadcast('dhcpLeaseAssigned', lease);
      this.auditLog('DHCP_LEASE_ASSIGNED', lease);
      publish('network.dhcp.lease.issued', { deviceId: lease.deviceId || lease.hostname, ip: lease.ip || lease.ipAddress, mac: lease.mac || lease.macAddress });
    });
    
    this.dhcpManager.on('leaseExpired', (lease) => {
      this.broadcast('dhcpLeaseExpired', lease);
      this.auditLog('DHCP_LEASE_EXPIRED', lease);
    });
    
    this.dhcpManager.on('leaseRenewed', (lease) => {
      this.broadcast('dhcpLeaseRenewed', lease);
    });
    
    // Network discovery events
    this.networkDiscovery.on('deviceDiscovered', (device) => {
      this.broadcast('deviceDiscovered', device);
      this.networkAnalytics.recordDeviceEvent('discovered', device);
    });
    
    this.networkDiscovery.on('deviceOffline', (device) => {
      this.broadcast('deviceOffline', device);
      this.networkAnalytics.recordDeviceEvent('offline', device);
    });
    
    this.networkDiscovery.on('deviceOnline', (device) => {
      this.broadcast('deviceOnline', device);
      this.networkAnalytics.recordDeviceEvent('online', device);
    });
    
    // Security events
    this.securityScanner.on('vulnerabilityDetected', (vulnerability) => {
      this.broadcast('securityAlert', vulnerability);
      this.auditLog('SECURITY_VULNERABILITY_DETECTED', vulnerability);
    });
    
    this.securityScanner.on('intrusionDetected', (intrusion) => {
      this.broadcast('securityAlert', intrusion);
      this.auditLog('NETWORK_INTRUSION_DETECTED', intrusion);
    });
    
    // Firewall events
    this.firewallManager.on('ruleAdded', (rule) => {
      this.broadcast('firewallRuleAdded', rule);
      this.auditLog('FIREWALL_RULE_ADDED', rule);
    });
    
    this.firewallManager.on('ruleBlocked', (event) => {
      this.broadcast('firewallBlocked', event);
    });
    
    // VPN events
    this.vpnManager.on('connectionEstablished', (connection) => {
      this.broadcast('vpnConnectionEstablished', connection);
      this.auditLog('VPN_CONNECTION_ESTABLISHED', connection);
    });
    
    this.vpnManager.on('connectionTerminated', (connection) => {
      this.broadcast('vpnConnectionTerminated', connection);
      this.auditLog('VPN_CONNECTION_TERMINATED', connection);
    });
    
    // Bandwidth management events
    this.bandwidthManager.on('bandwidthExceeded', (event) => {
      this.broadcast('bandwidthAlert', event);
      this.auditLog('BANDWIDTH_LIMIT_EXCEEDED', event);
    });
    
    // Policy engine events
    this.policyEngine.on('policyViolation', (violation) => {
      this.broadcast('policyViolation', violation);
      this.auditLog('POLICY_VIOLATION', violation);
    });
    
    this.policyEngine.on('policyApplied', (policy) => {
      this.broadcast('policyApplied', policy);
      this.auditLog('POLICY_APPLIED', policy);
    });
    
    // Network monitoring events
    this.networkMonitoring.on('performanceAlert', (alert) => {
      this.broadcast('networkPerformanceAlert', alert);
    });
    
    this.networkMonitoring.on('outageDetected', (outage) => {
      this.broadcast('networkOutage', outage);
      this.auditLog('NETWORK_OUTAGE_DETECTED', outage);
    });
    
    // File share events
    this.fileShareManager.on('shareCreated', (share) => {
      this.broadcast('fileShareCreated', share);
      this.auditLog('FILE_SHARE_CREATED', share);
    });
    
    this.fileShareManager.on('accessGranted', (access) => {
      this.broadcast('fileShareAccessGranted', access);
      this.auditLog('FILE_SHARE_ACCESS_GRANTED', access);
    });
    
    this.fileShareManager.on('accessDenied', (access) => {
      this.broadcast('fileShareAccessDenied', access);
      this.auditLog('FILE_SHARE_ACCESS_DENIED', access);
    });
    
    // Compliance events
    this.complianceManager.on('complianceViolation', (violation) => {
      this.broadcast('complianceViolation', violation);
      this.auditLog('COMPLIANCE_VIOLATION', violation);
    });
    
    // Circuit breaker events
    this.on('circuitBreakerOpen', (service) => {
      this.broadcast('serviceUnavailable', { service, reason: 'Circuit breaker open' });
    });
  }

  generateRequestId() {
    return `net-${++this.requestId}-${Date.now()}`;
  }
  
  requiresAuth(messageType) {
    const protectedOperations = [
      'dnsManagement', 'dhcpManagement', 'firewallRule', 
      'vpnManagement', 'bandwidthControl', 'policyApply',
      'securityScan', 'complianceCheck'
    ];
    return protectedOperations.includes(messageType);
  }
  
  requiresPermission(messageType) {
    return this.requiresAuth(messageType);
  }
  
  hasPermission(ws, messageType) {
    if (!ws.permissions || ws.permissions.length === 0) {
      return false;
    }
    
    const permissionMap = {
      'dnsManagement': ['network:dns:manage'],
      'dhcpManagement': ['network:dhcp:manage'],
      'firewallRule': ['network:firewall:manage'],
      'vpnManagement': ['network:vpn:manage'],
      'bandwidthControl': ['network:bandwidth:manage'],
      'policyApply': ['network:policy:manage'],
      'securityScan': ['network:security:scan'],
      'complianceCheck': ['network:compliance:check']
    };
    
    const requiredPerms = permissionMap[messageType] || [];
    return requiredPerms.some(perm => ws.permissions.includes(perm)) || 
           ws.permissions.includes('network:admin');
  }
  
  getRequiredPermission(messageType) {
    const permissionMap = {
      'dnsManagement': 'network:dns:manage',
      'dhcpManagement': 'network:dhcp:manage',
      'firewallRule': 'network:firewall:manage',
      'vpnManagement': 'network:vpn:manage',
      'bandwidthControl': 'network:bandwidth:manage',
      'policyApply': 'network:policy:manage',
      'securityScan': 'network:security:scan',
      'complianceCheck': 'network:compliance:check'
    };
    
    return permissionMap[messageType] || 'network:read';
  }
  
  async validateAuthToken(token) {
    try {
      // In real implementation, validate JWT token or session
      // This is a placeholder implementation
      if (!token) {
        return { valid: false, error: 'No token provided' };
      }
      
      // Mock validation - replace with real JWT verification
      if (token === 'mock-admin-token') {
        return {
          valid: true,
          user: { id: 'admin', username: 'admin' },
          permissions: ['network:admin']
        };
      }
      
      if (token === 'mock-user-token') {
        return {
          valid: true,
          user: { id: 'user1', username: 'user1' },
          permissions: ['network:read', 'network:dns:manage']
        };
      }
      
      return { valid: false, error: 'Invalid token' };
    } catch (error) {
      logger.error('❌ Token validation error:', error);
      return { valid: false, error: 'Token validation failed' };
    }
  }
  
  auditLog(action, data) {
    const logEntry = {
      timestamp: new Date().toISOString(),
      action,
      data,
      service: 'network-infrastructure'
    };
    
    logger.info('📋 Network audit log', logEntry);
    
    // Store in Redis for audit trail
    if (this.redis) {
      this.redis.lpush('network:audit:log', JSON.stringify(logEntry)).catch(err => {
        logger.warn('Failed to store audit log:', err);
      });
    }
  }
  
  async broadcastNetworkStatus() {
    try {
      const status = {
        timestamp: new Date().toISOString(),
        dns: await this.dnsManager.getStatus(),
        dhcp: await this.dhcpManager.getStatus(),
        firewall: await this.firewallManager.getStatus(),
        vpn: await this.vpnManager.getStatus(),
        bandwidth: await this.bandwidthManager.getStatus(),
        security: await this.securityScanner.getStatus(),
        compliance: await this.complianceManager.getStatus(),
        performance: await this.networkMonitoring.getPerformanceMetrics()
      };
      
      this.broadcast('networkStatus', status);
    } catch (error) {
      logger.error('❌ Failed to broadcast network status:', error);
    }
  }
  
  async sendNetworkStatus(ws, requestId) {
    try {
      const status = {
        timestamp: new Date().toISOString(),
        dns: await this.dnsManager.getStatus(),
        dhcp: await this.dhcpManager.getStatus(),
        firewall: await this.firewallManager.getStatus(),
        vpn: await this.vpnManager.getStatus(),
        bandwidth: await this.bandwidthManager.getStatus(),
        security: await this.securityScanner.getStatus(),
        compliance: await this.complianceManager.getStatus(),
        performance: await this.networkMonitoring.getPerformanceMetrics()
      };
      
      ws.send(JSON.stringify({
        type: 'networkStatusResult',
        requestId,
        data: status,
        timestamp: new Date().toISOString()
      }));
    } catch (error) {
      logger.error('❌ Failed to send network status:', error);
      ws.send(JSON.stringify({
        type: 'networkStatusResult',
        requestId,
        error: 'Failed to retrieve network status',
        timestamp: new Date().toISOString()
      }));
    }
  }

  verifyWebSocketClient(info) {
    // In production, implement proper client verification
    return true;
  }

  broadcast(type, data) {
    const message = JSON.stringify({
      type,
      data,
      timestamp: new Date().toISOString()
    });

    this.wss.clients.forEach(client => {
      if (client.readyState === WebSocket.OPEN) {
        client.send(message);
      }
    });
  }

  broadcastToSubscribers(subscription, data) {
    const message = JSON.stringify({
      type: 'subscriptionUpdate',
      subscription,
      data,
      timestamp: new Date().toISOString()
    });

    this.wss.clients.forEach(client => {
      if (client.readyState === WebSocket.OPEN && client.subscriptions.has(subscription)) {
        client.send(message);
      }
    });
  }

  cleanupClientSubscriptions(ws) {
    ws.subscriptions.clear();
  }

  async handleSubscription(ws, subscription, options, requestId) {
    ws.subscriptions.add(subscription);
    ws.send(JSON.stringify({
      type: 'subscriptionConfirmed',
      requestId,
      subscription,
      timestamp: new Date().toISOString()
    }));
  }

  async handleUnsubscription(ws, subscription, requestId) {
    ws.subscriptions.delete(subscription);
    ws.send(JSON.stringify({
      type: 'unsubscriptionConfirmed',
      requestId,
      subscription,
      timestamp: new Date().toISOString()
    }));
  }

  // Placeholder handlers for additional WebSocket message types
  async handleDNSQuery(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'dnsQueryResult', requestId, data: 'Mock DNS query result' }));
  }

  async handleDNSManagement(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'dnsManagementResult', requestId, data: 'Mock DNS management result' }));
  }

  async handleDHCPLease(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'dhcpLeaseResult', requestId, data: 'Mock DHCP lease result' }));
  }

  async handleDHCPManagement(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'dhcpManagementResult', requestId, data: 'Mock DHCP management result' }));
  }

  async handleFirewallRule(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'firewallRuleResult', requestId, data: 'Mock firewall rule result' }));
  }

  async handleVPNManagement(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'vpnManagementResult', requestId, data: 'Mock VPN management result' }));
  }

  async handleBandwidthControl(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'bandwidthControlResult', requestId, data: 'Mock bandwidth control result' }));
  }

  async handleSecurityScan(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'securityScanResult', requestId, data: 'Mock security scan result' }));
  }

  async handleComplianceCheck(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'complianceCheckResult', requestId, data: 'Mock compliance check result' }));
  }

  async handleNetworkAnalytics(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'networkAnalyticsResult', requestId, data: 'Mock network analytics result' }));
  }

  async handlePolicyApplication(ws, data, requestId) {
    // Implementation would go here
    ws.send(JSON.stringify({ type: 'policyApplicationResult', requestId, data: 'Mock policy application result' }));
  }

  initializeRoutes() {
    // Enhanced health check with detailed status
    this.app.get('/health', async (req, res) => {
      try {
        const healthStatus = {
          status: 'healthy',
          service: 'enterprise-network-infrastructure',
          version: process.env.npm_package_version || '2.0.0',
          uptime: process.uptime(),
          timestamp: new Date().toISOString(),
          environment: config.environment || 'development',
          pid: process.pid,
          memory: process.memoryUsage(),
          services: {
            dns: await this.dnsManager.getHealthStatus(),
            dhcp: await this.dhcpManager.getHealthStatus(),
            firewall: await this.firewallManager.getHealthStatus(),
            vpn: await this.vpnManager.getHealthStatus(),
            monitoring: await this.networkMonitoring.getHealthStatus(),
            security: await this.securityScanner.getHealthStatus(),
            analytics: await this.networkAnalytics.getHealthStatus()
          },
          websocket: {
            connected: this.wss.clients.size,
            port: config.websocket.port ?? 8081
          },
          redis: this.redis ? 'connected' : 'disconnected'
        };
        
        res.json(healthStatus);
      } catch (error) {
        logger.error('❌ Health check error:', error);
        res.status(503).json({
          status: 'unhealthy',
          error: error.message,
          timestamp: new Date().toISOString()
        });
      }
    });
    
    // Detailed system metrics endpoint
    this.app.get('/api/network/metrics', async (req, res) => {
      try {
        const metrics = await this.networkAnalytics.getDetailedMetrics();
        res.json(metrics);
      } catch (error) {
        logger.error('❌ Metrics error:', error);
        res.status(500).json({ error: 'Failed to retrieve metrics' });
      }
    });

    // DNS management routes with enhanced functionality
    this.app.get('/api/network/dns/records', this.getDNSRecords.bind(this));
    this.app.post('/api/network/dns/records', this.createDNSRecord.bind(this));
    this.app.put('/api/network/dns/records/:id', this.updateDNSRecord.bind(this));
    this.app.delete('/api/network/dns/records/:id', this.deleteDNSRecord.bind(this));
    this.app.get('/api/network/dns/zones', this.getDNSZones.bind(this));
    // DNS zone creation is network-critical (a new/hijacked zone can redirect
    // resolution for an entire domain) -> admin only.
    this.app.post('/api/network/dns/zones', requireAdmin, this.createDNSZone.bind(this));
    this.app.get('/api/network/dns/analytics', this.getDNSAnalytics.bind(this));
    
    // DHCP management routes with reservation management
    this.app.get('/api/network/dhcp/leases', this.getDHCPLeases.bind(this));
    this.app.post('/api/network/dhcp/leases', this.createDHCPLease.bind(this));
    this.app.delete('/api/network/dhcp/leases/:id', this.releaseDHCPLease.bind(this));
    this.app.get('/api/network/dhcp/reservations', this.getDHCPReservations.bind(this));
    this.app.post('/api/network/dhcp/reservations', this.createDHCPReservation.bind(this));
    this.app.get('/api/network/dhcp/scopes', this.getDHCPScopes.bind(this));
    this.app.post('/api/network/dhcp/scopes', this.createDHCPScope.bind(this));
    
    // Enhanced network discovery and monitoring
    this.app.post('/api/network/scan', this.performNetworkScan.bind(this));
    this.app.get('/api/network/devices', this.getDiscoveredDevices.bind(this));
    this.app.get('/api/network/topology', this.getNetworkTopology.bind(this));
    this.app.get('/api/network/performance', this.getNetworkPerformance.bind(this));
    this.app.post('/api/network/trace', this.performNetworkTrace.bind(this));
    
    // Security and compliance
    this.app.post('/api/network/security/scan', this.performSecurityScan.bind(this));
    this.app.get('/api/network/security/vulnerabilities', this.getVulnerabilities.bind(this));
    this.app.get('/api/network/compliance/report', this.getComplianceReport.bind(this));
    this.app.post('/api/network/compliance/remediate', this.remediateCompliance.bind(this));
    
    // File share management with enhanced permissions
    this.app.get('/api/network/shares', this.getFileShares.bind(this));
    this.app.post('/api/network/shares', this.createFileShare.bind(this));
    this.app.put('/api/network/shares/:id', this.updateFileShare.bind(this));
    this.app.delete('/api/network/shares/:id', this.deleteFileShare.bind(this));
    this.app.get('/api/network/shares/:id/permissions', this.getSharePermissions.bind(this));
    this.app.post('/api/network/shares/:id/permissions', this.setSharePermissions.bind(this));
    
    // VLAN management with advanced features. Mutations are network-critical
    // (re-segmenting the network / moving ports between VLANs) -> admin only.
    this.app.get('/api/network/vlans', this.getVLANs.bind(this));
    this.app.post('/api/network/vlans', requireAdmin, this.createVLAN.bind(this));
    this.app.put('/api/network/vlans/:id', requireAdmin, this.updateVLAN.bind(this));
    this.app.delete('/api/network/vlans/:id', requireAdmin, this.deleteVLAN.bind(this));
    this.app.get('/api/network/vlans/:id/devices', this.getVLANDevices.bind(this));

    // Enhanced firewall management. Mutations are network-critical (perimeter
    // rules / traffic blocking) -> admin only.
    this.app.get('/api/network/firewall/rules', this.getFirewallRules.bind(this));
    this.app.post('/api/network/firewall/rules', requireAdmin, this.createFirewallRule.bind(this));
    this.app.put('/api/network/firewall/rules/:id', requireAdmin, this.updateFirewallRule.bind(this));
    this.app.delete('/api/network/firewall/rules/:id', requireAdmin, this.deleteFirewallRule.bind(this));
    this.app.get('/api/network/firewall/logs', this.getFirewallLogs.bind(this));
    this.app.post('/api/network/firewall/block', requireAdmin, this.blockTraffic.bind(this));
    
    // VPN management with certificate handling
    this.app.get('/api/network/vpn/connections', this.getVPNConnections.bind(this));
    this.app.post('/api/network/vpn/connect', this.establishVPNConnection.bind(this));
    this.app.post('/api/network/vpn/disconnect', this.terminateVPNConnection.bind(this));
    this.app.get('/api/network/vpn/certificates', this.getVPNCertificates.bind(this));
    this.app.post('/api/network/vpn/certificates', this.generateVPNCertificate.bind(this));
    
    // Bandwidth management
    this.app.get('/api/network/bandwidth/usage', this.getBandwidthUsage.bind(this));
    this.app.post('/api/network/bandwidth/limit', this.setBandwidthLimit.bind(this));
    this.app.get('/api/network/bandwidth/policies', this.getBandwidthPolicies.bind(this));
    this.app.post('/api/network/bandwidth/policies', this.createBandwidthPolicy.bind(this));
    
    // Load balancer with health checks
    this.app.get('/api/network/loadbalancer/status', this.getLoadBalancerStatus.bind(this));
    this.app.post('/api/network/loadbalancer/configure', this.configureLoadBalancer.bind(this));
    this.app.get('/api/network/loadbalancer/pools', this.getLoadBalancerPools.bind(this));
    this.app.post('/api/network/loadbalancer/pools', this.createLoadBalancerPool.bind(this));
    
    // Policy engine endpoints
    this.app.get('/api/network/policies', this.getNetworkPolicies.bind(this));
    this.app.post('/api/network/policies', this.createNetworkPolicy.bind(this));
    this.app.put('/api/network/policies/:id', this.updateNetworkPolicy.bind(this));
    this.app.delete('/api/network/policies/:id', this.deleteNetworkPolicy.bind(this));
    this.app.post('/api/network/policies/:id/apply', this.applyNetworkPolicy.bind(this));
    
    // Network analytics and reporting
    this.app.get('/api/network/analytics/traffic', this.getTrafficAnalytics.bind(this));
    this.app.get('/api/network/analytics/performance', this.getPerformanceAnalytics.bind(this));
    this.app.get('/api/network/analytics/security', this.getSecurityAnalytics.bind(this));
    this.app.get('/api/network/reports/usage', this.generateUsageReport.bind(this));
    this.app.get('/api/network/reports/security', this.generateSecurityReport.bind(this));

    // Enhanced error handling with detailed logging
    this.app.use(this.errorHandler.bind(this));
  }

  errorHandler(error, req, res, next) {
    const errorId = uuidv4();
    
    logger.error('❌ Network service error:', {
      errorId,
      error: error.message,
      stack: config.environment === 'development' ? error.stack : undefined,
      url: req.url,
      method: req.method,
      ip: req.ip,
      userAgent: req.headers['user-agent'],
      requestId: req.id,
      networkZone: req.networkZone,
      timestamp: new Date().toISOString()
    });
    
    // Store error in Redis for analysis
    if (this.redis) {
      this.redis.lpush('network:errors', JSON.stringify({
        errorId,
        message: error.message,
        url: req.url,
        method: req.method,
        timestamp: new Date().toISOString(),
        requestId: req.id
      })).catch(err => {
        logger.warn('Failed to store error in Redis:', err);
      });
    }
    
    // Broadcast error to monitoring subscribers
    this.broadcastToSubscribers('error', {
      errorId,
      service: 'network-infrastructure',
      message: error.message,
      url: req.url,
      timestamp: new Date().toISOString()
    });
    
    res.status(error.status || 500).json({
      error: config.environment === 'development' ? error.message : 'Internal server error',
      errorId,
      timestamp: new Date().toISOString(),
      requestId: req.id,
      support: 'Please contact support with the error ID for assistance'
    });
  }

  async start(port = process.env.PORT || 3003) {
    // Initialize database (non-fatal – falls back to in-memory on failure)
    await db.initDb();
    await this.loadDbCacheIntoMemory();
    connectBus();

    // Returns a Promise resolving to the listening http.Server (mirrors
    // services/core/kerberos-kdc's src/index.js start()) so a caller —
    // notably the e2e test suite, which needs the handle to close it in
    // after() — can await startup instead of racing app.listen()'s callback.
    return new Promise((resolve) => {
      this.server = this.app.listen(port, () => {
        logger.info(`🌐 Enterprise Network Infrastructure Service started on port ${port}`);
        logger.info(`📊 Health check: http://localhost:${port}/health`);
        logger.info(`🔧 Network management: http://localhost:${port}/api/network`);
        logger.info(`🌐 WebSocket server: ws://localhost:${config.websocket.port ?? 8081}`);
        logger.info(`🔒 Security features: Enabled`);
        logger.info(`📈 Analytics: Enabled`);
        logger.info(`📋 Compliance monitoring: Enabled`);
        logger.info(`🗄️ Database persistence: ${db.isAvailable() ? 'enabled' : 'in-memory fallback'}`);

        // Start background services
        this.startBackgroundServices();
        resolve(this.server);
      });
    });
  }

  /**
   * Pre-warm the in-memory caches of the individual managers from PostgreSQL so
   * that the existing manager implementations keep working transparently.
   */
  async loadDbCacheIntoMemory() {
    if (!db.isAvailable()) return;

    try {
      const [dnsRecords, dhcpLeases, vlans] = await Promise.all([
        db.getDnsRecords(),
        db.getDhcpLeases(),
        db.getVlans(),
      ]);

      // Push records into managers if they expose a cache-load interface
      if (typeof this.dnsManager.loadRecords === 'function') {
        this.dnsManager.loadRecords(dnsRecords);
      }
      if (typeof this.dhcpManager.loadLeases === 'function') {
        this.dhcpManager.loadLeases(dhcpLeases);
      }
      if (typeof this.vlanManager.loadVlans === 'function') {
        this.vlanManager.loadVlans(vlans);
      }

      logger.info(`🗄️ Loaded from DB: ${dnsRecords.length} DNS records, ${dhcpLeases.length} DHCP leases, ${vlans.length} VLANs`);
    } catch (err) {
      logger.warn('⚠️ Failed to pre-warm in-memory cache from DB:', err.message);
    }
  }
  
  startBackgroundServices() {
    if (process.env.ENABLE_DNS_SERVER === 'true') {
      this.dnsManager.startDNSServer().catch((error) => logger.error('❌ DNS server failed to start:', error));
    }

    // One worker is enough: several would ping every device several times.
    if (process.env.ENABLE_NETWORK_MONITORING === 'true' && process.env.MONITORING_WORKER !== 'false') {
      this.networkMonitor = new NetworkMonitor();
      this.networkMonitor.startMonitoring();
    }

    // Start continuous network monitoring
    // .unref()'d for the same reason as the WebSocket timers above — a
    // background poller shouldn't be the thing keeping the process (or an
    // e2e test run) alive.
    setInterval(async () => {
      try {
        await this.networkMonitoring.performHealthCheck();
        await this.securityScanner.performSecurityScan();
        await this.complianceManager.performComplianceCheck();
      } catch (error) {
        logger.error('❌ Background service error:', error);
      }
    }, 5 * 60 * 1000).unref(); // Every 5 minutes

    // Start analytics collection
    setInterval(async () => {
      try {
        await this.networkAnalytics.collectMetrics();
      } catch (error) {
        logger.error('❌ Analytics collection error:', error);
      }
    }, 60 * 1000).unref(); // Every minute

    logger.info('🔄 Background services started');
  }
  
  async gracefulShutdown() {
    logger.info('🛑 Starting graceful shutdown...');
    
    // Close WebSocket connections
    if (this.wss) {
      this.wss.clients.forEach((ws) => {
        ws.close(1001, 'Server shutting down');
      });
      this.wss.close();
    }
    
    // Close HTTP server
    if (this.server) {
      this.server.close(() => {
        logger.info('✅ HTTP server closed');
      });
    }
    
    // Close Redis connection
    if (this.redis) {
      await this.redis.quit();
      logger.info('✅ Redis connection closed');
    }
    
    // Cleanup services
    await this.dnsManager.stop();
    await this.networkMonitor?.stop();
    await this.networkMonitoring.cleanup();
    await this.securityScanner.cleanup();
    await this.networkAnalytics.cleanup();
    
    logger.info('✅ Graceful shutdown completed');
    process.exit(0);
  }
  
  // Additional handler methods for new endpoints would be implemented here
  // These are placeholder implementations - in a real system, these would
  // contain the full business logic
  
  async getDNSAnalytics(req, res) {
    try {
      const analytics = await this.networkAnalytics.getDNSAnalytics();
      res.json({ analytics, timestamp: new Date().toISOString() });
    } catch (error) {
      next(error);
    }
  }
  
  async getNetworkTopology(req, res) {
    try {
      const topology = await this.networkDiscovery.getNetworkTopology();
      res.json({ topology, timestamp: new Date().toISOString() });
    } catch (error) {
      next(error);
    }
  }
  
  async performSecurityScan(req, res) {
    try {
      const { target, scanType = 'vulnerability' } = req.body;
      const result = await this.securityScanner.performScan(target, scanType);
      res.json({ result, timestamp: new Date().toISOString() });
    } catch (error) {
      next(error);
    }
  }
  
  async getComplianceReport(req, res) {
    try {
      const { framework = 'SOC2' } = req.query;
      const report = await this.complianceManager.generateReport(framework);
      res.json({ report, timestamp: new Date().toISOString() });
    } catch (error) {
      next(error);
    }
  }
  
  async getBandwidthUsage(req, res) {
    try {
      const { timeRange = '24h' } = req.query;
      const usage = await this.bandwidthManager.getUsageReport(timeRange);
      res.json({ usage, timestamp: new Date().toISOString() });
    } catch (error) {
      next(error);
    }
  }
  
  async createNetworkPolicy(req, res) {
    try {
      const policy = await this.policyEngine.createPolicy(req.body);
      this.auditLog('NETWORK_POLICY_CREATED', { policy });
      res.status(201).json({ policy, timestamp: new Date().toISOString() });
    } catch (error) {
      next(error);
    }
  }

  // ── DNS route handlers (DB-first, in-memory fallback) ──────────────────────

  async getDNSRecords(req, res) {
    try {
      if (db.isAvailable()) {
        const { zone } = req.query;
        const records = await db.getDnsRecords(zone || undefined);
        return res.json({ records, source: 'db', timestamp: new Date().toISOString() });
      }
      // In-memory fallback
      const records = await this.dnsManager.getRecords(req.query);
      res.json({ records, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('getDNSRecords error:', error);
      res.status(500).json({ error: 'Failed to retrieve DNS records' });
    }
  }

  async createDNSRecord(req, res) {
    try {
      if (db.isAvailable()) {
        const record = await db.upsertDnsRecord(req.body);
        this.auditLog('DNS_RECORD_CREATED', record);
        this.broadcast('dnsRecordCreated', record);
        publish('network.dns.updated', { record, action: 'created' });
        return res.status(201).json({ record, source: 'db', timestamp: new Date().toISOString() });
      }
      // In-memory fallback
      const record = await this.dnsManager.createRecord(req.body);
      publish('network.dns.updated', { record, action: 'created' });
      res.status(201).json({ record, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('createDNSRecord error:', error);
      res.status(500).json({ error: 'Failed to create DNS record' });
    }
  }

  async updateDNSRecord(req, res) {
    try {
      const payload = { ...req.body, id: req.params.id };
      if (db.isAvailable()) {
        const record = await db.upsertDnsRecord(payload);
        this.auditLog('DNS_RECORD_UPDATED', record);
        this.broadcast('dnsRecordUpdated', record);
        publish('network.dns.updated', { record, action: 'updated' });
        return res.json({ record, source: 'db', timestamp: new Date().toISOString() });
      }
      const record = await this.dnsManager.updateRecord(req.params.id, req.body);
      publish('network.dns.updated', { record, action: 'updated' });
      res.json({ record, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('updateDNSRecord error:', error);
      res.status(500).json({ error: 'Failed to update DNS record' });
    }
  }

  async deleteDNSRecord(req, res) {
    try {
      const { id } = req.params;
      if (db.isAvailable()) {
        const deleted = await db.deleteDnsRecord(id);
        if (!deleted) return res.status(404).json({ error: 'DNS record not found' });
        this.auditLog('DNS_RECORD_DELETED', { id });
        this.broadcast('dnsRecordDeleted', { recordId: id });
        return res.json({ success: true, source: 'db', timestamp: new Date().toISOString() });
      }
      await this.dnsManager.deleteRecord(id);
      res.json({ success: true, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('deleteDNSRecord error:', error);
      res.status(500).json({ error: 'Failed to delete DNS record' });
    }
  }

  async getDNSZones(req, res) {
    try {
      if (db.isAvailable()) {
        // Derive distinct zones from the dns_records table via getDnsRecords
        const records = await db.getDnsRecords();
        const zones = [...new Set(records.map(r => r.zone))].map(z => ({ zone: z }));
        return res.json({ zones, source: 'db', timestamp: new Date().toISOString() });
      }
      // Found while adding e2e auth coverage (see __tests__/api.e2e.test.js):
      // this and the 11 other `await (x.y ? x.y(z) : w)` call sites below
      // were previously written as `await x.y ? x.y(z) : w`. `await` binds
      // tighter than `?:`, so that parsed as `(await x.y) ? x.y(z) : w` —
      // the manager call was never awaited (a truthy function reference was
      // returned on the happy path instead of its result) and, on the
      // in-memory-fallback DHCP/VLAN routes, an unawaited rejection became
      // an unhandled promise rejection — which crashes the Node process by
      // default. Not an auth issue, but a real stability bug an
      // authenticated caller could trigger; fixed with explicit parens.
      const zones = await (this.dnsManager.getZones ? this.dnsManager.getZones() : []);
      res.json({ zones, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('getDNSZones error:', error);
      res.status(500).json({ error: 'Failed to retrieve DNS zones' });
    }
  }

  async createDNSZone(req, res) {
    try {
      const zone = await (this.dnsManager.createZone ? this.dnsManager.createZone(req.body) : req.body);
      res.status(201).json({ zone, timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('createDNSZone error:', error);
      res.status(500).json({ error: 'Failed to create DNS zone' });
    }
  }

  // ── DHCP route handlers (DB-first, in-memory fallback) ─────────────────────

  async getDHCPLeases(req, res) {
    try {
      if (db.isAvailable()) {
        const leases = await db.getDhcpLeases();
        return res.json({ leases, source: 'db', timestamp: new Date().toISOString() });
      }
      const leases = await (this.dhcpManager.getLeases ? this.dhcpManager.getLeases() : []);
      res.json({ leases, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('getDHCPLeases error:', error);
      res.status(500).json({ error: 'Failed to retrieve DHCP leases' });
    }
  }

  async createDHCPLease(req, res) {
    try {
      if (db.isAvailable()) {
        const lease = await db.upsertDhcpLease(req.body);
        this.auditLog('DHCP_LEASE_CREATED', lease);
        this.broadcast('dhcpLeaseAssigned', lease);
        publish('network.dhcp.lease.issued', { deviceId: lease.deviceId || lease.hostname, ip: lease.ip || lease.ip_address, mac: lease.mac || lease.mac_address });
        return res.status(201).json({ lease, source: 'db', timestamp: new Date().toISOString() });
      }
      const lease = await (this.dhcpManager.createLease ? this.dhcpManager.createLease(req.body) : req.body);
      publish('network.dhcp.lease.issued', { deviceId: lease.deviceId || lease.hostname, ip: lease.ip || lease.ip_address, mac: lease.mac || lease.mac_address });
      res.status(201).json({ lease, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('createDHCPLease error:', error);
      res.status(500).json({ error: 'Failed to create DHCP lease' });
    }
  }

  async releaseDHCPLease(req, res) {
    try {
      if (db.isAvailable()) {
        await db.upsertDhcpLease({ mac_address: req.params.id, status: 'released' });
        return res.json({ success: true, source: 'db', timestamp: new Date().toISOString() });
      }
      if (this.dhcpManager.releaseLease) await this.dhcpManager.releaseLease(req.params.id);
      res.json({ success: true, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('releaseDHCPLease error:', error);
      res.status(500).json({ error: 'Failed to release DHCP lease' });
    }
  }

  async getDHCPReservations(req, res) {
    try {
      const reservations = await (this.dhcpManager.getReservations ? this.dhcpManager.getReservations() : []);
      res.json({ reservations, timestamp: new Date().toISOString() });
    } catch (error) { res.status(500).json({ error: 'Failed to retrieve DHCP reservations' }); }
  }

  async createDHCPReservation(req, res) {
    try {
      const reservation = await (this.dhcpManager.createReservation ? this.dhcpManager.createReservation(req.body) : req.body);
      res.status(201).json({ reservation, timestamp: new Date().toISOString() });
    } catch (error) { res.status(500).json({ error: 'Failed to create DHCP reservation' }); }
  }

  async getDHCPScopes(req, res) {
    try {
      const scopes = await (this.dhcpManager.getScopes ? this.dhcpManager.getScopes() : []);
      res.json({ scopes, timestamp: new Date().toISOString() });
    } catch (error) { res.status(500).json({ error: 'Failed to retrieve DHCP scopes' }); }
  }

  async createDHCPScope(req, res) {
    try {
      const scope = await (this.dhcpManager.createScope ? this.dhcpManager.createScope(req.body) : req.body);
      res.status(201).json({ scope, timestamp: new Date().toISOString() });
    } catch (error) { res.status(500).json({ error: 'Failed to create DHCP scope' }); }
  }

  // ── VLAN route handlers (DB-first, in-memory fallback) ─────────────────────

  async getVLANs(req, res) {
    try {
      if (db.isAvailable()) {
        const vlans = await db.getVlans();
        return res.json({ vlans, source: 'db', timestamp: new Date().toISOString() });
      }
      const vlans = await (this.vlanManager.getVlans ? this.vlanManager.getVlans() : []);
      res.json({ vlans, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('getVLANs error:', error);
      res.status(500).json({ error: 'Failed to retrieve VLANs' });
    }
  }

  async createVLAN(req, res) {
    try {
      if (db.isAvailable()) {
        const vlan = await db.upsertVlan(req.body);
        this.auditLog('VLAN_CREATED', vlan);
        publish('network.vlan.created', { vlanId: vlan.id || vlan.vlan_id, name: vlan.name });
        return res.status(201).json({ vlan, source: 'db', timestamp: new Date().toISOString() });
      }
      const vlan = await (this.vlanManager.createVlan ? this.vlanManager.createVlan(req.body) : req.body);
      publish('network.vlan.created', { vlanId: vlan.id || vlan.vlan_id, name: vlan.name });
      res.status(201).json({ vlan, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('createVLAN error:', error);
      res.status(500).json({ error: 'Failed to create VLAN' });
    }
  }

  async updateVLAN(req, res) {
    try {
      const payload = { ...req.body, id: parseInt(req.params.id, 10) };
      if (db.isAvailable()) {
        const vlan = await db.upsertVlan(payload);
        this.auditLog('VLAN_UPDATED', vlan);
        return res.json({ vlan, source: 'db', timestamp: new Date().toISOString() });
      }
      const vlan = await (this.vlanManager.updateVlan ? this.vlanManager.updateVlan(req.params.id, req.body) : payload);
      res.json({ vlan, source: 'memory', timestamp: new Date().toISOString() });
    } catch (error) {
      logger.error('updateVLAN error:', error);
      res.status(500).json({ error: 'Failed to update VLAN' });
    }
  }

  async deleteVLAN(req, res) {
    try {
      if (this.vlanManager.deleteVlan) await this.vlanManager.deleteVlan(req.params.id);
      res.json({ success: true, timestamp: new Date().toISOString() });
    } catch (error) { res.status(500).json({ error: 'Failed to delete VLAN' }); }
  }

  async getVLANDevices(req, res) {
    try {
      const devices = await (this.vlanManager.getDevices ? this.vlanManager.getDevices(req.params.id) : []);
      res.json({ devices, timestamp: new Date().toISOString() });
    } catch (error) { res.status(500).json({ error: 'Failed to retrieve VLAN devices' }); }
  }

  // ── Remaining placeholder handlers ─────────────────────────────────────────

  async performNetworkScan(req, res) {
    if (!discoveryEnabled()) return res.status(503).json({ error: DISCOVERY_OFF });
    res.json({ message: 'Network scan endpoint - implementation needed' });
  }
  async getDiscoveredDevices(req, res) { res.json({ message: 'Discovered devices endpoint - implementation needed' }); }
  async getNetworkPerformance(req, res) { res.json({ message: 'Network performance endpoint - implementation needed' }); }
  async performNetworkTrace(req, res) { res.json({ message: 'Network trace endpoint - implementation needed' }); }
  async getVulnerabilities(req, res) { res.json({ message: 'Vulnerabilities endpoint - implementation needed' }); }
  async remediateCompliance(req, res) { res.json({ message: 'Remediate compliance endpoint - implementation needed' }); }
  async getFileShares(req, res) { res.json({ message: 'File shares endpoint - implementation needed' }); }
  async createFileShare(req, res) { res.json({ message: 'Create file share endpoint - implementation needed' }); }
  async updateFileShare(req, res) { res.json({ message: 'Update file share endpoint - implementation needed' }); }
  async deleteFileShare(req, res) { res.json({ message: 'Delete file share endpoint - implementation needed' }); }
  async getSharePermissions(req, res) { res.json({ message: 'Share permissions endpoint - implementation needed' }); }
  async setSharePermissions(req, res) { res.json({ message: 'Set share permissions endpoint - implementation needed' }); }
  async getFirewallRules(req, res) { res.json({ message: 'Firewall rules endpoint - implementation needed' }); }
  async createFirewallRule(req, res) { res.json({ message: 'Create firewall rule endpoint - implementation needed' }); }
  async updateFirewallRule(req, res) { res.json({ message: 'Update firewall rule endpoint - implementation needed' }); }
  async deleteFirewallRule(req, res) { res.json({ message: 'Delete firewall rule endpoint - implementation needed' }); }
  async getFirewallLogs(req, res) { res.json({ message: 'Firewall logs endpoint - implementation needed' }); }
  async blockTraffic(req, res) { res.json({ message: 'Block traffic endpoint - implementation needed' }); }
  async getVPNConnections(req, res) { res.json({ message: 'VPN connections endpoint - implementation needed' }); }
  async establishVPNConnection(req, res) { res.json({ message: 'Establish VPN connection endpoint - implementation needed' }); }
  async terminateVPNConnection(req, res) { res.json({ message: 'Terminate VPN connection endpoint - implementation needed' }); }
  async getVPNCertificates(req, res) { res.json({ message: 'VPN certificates endpoint - implementation needed' }); }
  async generateVPNCertificate(req, res) { res.json({ message: 'Generate VPN certificate endpoint - implementation needed' }); }
  async setBandwidthLimit(req, res) { res.json({ message: 'Set bandwidth limit endpoint - implementation needed' }); }
  async getBandwidthPolicies(req, res) { res.json({ message: 'Bandwidth policies endpoint - implementation needed' }); }
  async createBandwidthPolicy(req, res) { res.json({ message: 'Create bandwidth policy endpoint - implementation needed' }); }
  async getLoadBalancerStatus(req, res) { res.json({ message: 'Load balancer status endpoint - implementation needed' }); }
  async configureLoadBalancer(req, res) { res.json({ message: 'Configure load balancer endpoint - implementation needed' }); }
  async getLoadBalancerPools(req, res) { res.json({ message: 'Load balancer pools endpoint - implementation needed' }); }
  async createLoadBalancerPool(req, res) { res.json({ message: 'Create load balancer pool endpoint - implementation needed' }); }
  async getNetworkPolicies(req, res) { res.json({ message: 'Network policies endpoint - implementation needed' }); }
  async updateNetworkPolicy(req, res) { res.json({ message: 'Update network policy endpoint - implementation needed' }); }
  async deleteNetworkPolicy(req, res) { res.json({ message: 'Delete network policy endpoint - implementation needed' }); }
  async applyNetworkPolicy(req, res) { res.json({ message: 'Apply network policy endpoint - implementation needed' }); }
  async getTrafficAnalytics(req, res) { res.json({ message: 'Traffic analytics endpoint - implementation needed' }); }
  async getPerformanceAnalytics(req, res) { res.json({ message: 'Performance analytics endpoint - implementation needed' }); }
  async getSecurityAnalytics(req, res) { res.json({ message: 'Security analytics endpoint - implementation needed' }); }
  async generateUsageReport(req, res) { res.json({ message: 'Usage report endpoint - implementation needed' }); }
  async generateSecurityReport(req, res) { res.json({ message: 'Security report endpoint - implementation needed' }); }
}

// Graceful shutdown handling
process.on('SIGTERM', () => {
  logger.info('🛑 SIGTERM received, starting graceful shutdown');
  if (global.networkService) {
    global.networkService.gracefulShutdown();
  }
});

process.on('SIGINT', () => {
  logger.info('🛑 SIGINT received, starting graceful shutdown');
  if (global.networkService) {
    global.networkService.gracefulShutdown();
  }
});

// Only run the production entrypoint (cluster fork / auto-start) when this
// file is executed directly (docker entrypoint: `node src/index.js`).
// Previously there was no require.main guard at all here, so simply
// `require()`ing this module — e.g. from a test suite — either started a
// full HTTP+WebSocket server as a side effect of the import (in a
// non-cluster-master process) or forked worker processes (in a
// cluster-master process, which every plain `node -e "require(...)"`
// invocation is). That made the service untestable via the supertest
// pattern used elsewhere in this repo (see e.g.
// services/core/kerberos-kdc/src/index.js). Production behavior is
// unchanged: `node src/index.js` still hits this branch exactly as before.
if (require.main === module) {
  if (!cluster.isMaster) {
    const networkService = new EnterpriseNetworkInfrastructureService();
    global.networkService = networkService;
    networkService.start();
  } else {
    // Cluster mode: fork workers
    const numCPUs = Math.min(os.cpus().length, config.cluster?.maxWorkers || 4);
    logger.info(`🖥️ Starting ${numCPUs} network service workers`);

    let monitoringWorker;
    const forkMonitoringWorker = () => { monitoringWorker = cluster.fork({ MONITORING_WORKER: 'true' }); };
    const forkWorker = () => cluster.fork({ MONITORING_WORKER: 'false' });

    forkMonitoringWorker();
    for (let i = 1; i < numCPUs; i++) forkWorker();

    cluster.on('exit', (worker, code, signal) => {
      logger.warn(`⚠️ Worker ${worker.process.pid} died (code: ${code}, signal: ${signal})`);
      if (!worker.exitedAfterDisconnect) {
        logger.info('🔄 Restarting worker');
        if (worker === monitoringWorker) forkMonitoringWorker();
        else forkWorker();
      }
    });

    cluster.on('listening', (worker, address) => {
      logger.info(`✅ Worker ${worker.process.pid} listening on ${address.address}:${address.port}`);
    });
  }
}

// Build the exported instance, taking care not to construct a *second*,
// port-binding instance in the cluster-master process above (that branch
// only forks workers and never builds a networkService of its own — its
// module.exports is never consumed by anything, so there's nothing to build
// here for it). In every other case — a worker process running directly, or
// this file required as a module by the e2e test suite / a future embedder
// — reuse the one instance already on global.networkService, or build it
// fresh (bypassing cluster forking entirely) so callers get the same
// {app, start} shape kerberos-kdc/identity-service/etc. export, letting
// supertest drive the real Express app directly and await start() for the
// listening server handle to close afterwards.
const isClusterMaster = require.main === module && cluster.isMaster;
let networkServiceExport = global.networkService;
if (!networkServiceExport && !isClusterMaster) {
  networkServiceExport = new EnterpriseNetworkInfrastructureService();
  global.networkService = networkServiceExport;
}

module.exports = isClusterMaster
  ? { EnterpriseNetworkInfrastructureService }
  : {
      app: networkServiceExport.app,
      start: (port) => networkServiceExport.start(port),
      service: networkServiceExport,
      EnterpriseNetworkInfrastructureService,
    };
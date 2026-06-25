/**
 * Mini SIEM IndexedDB Wrapper with In-Memory Fallback
 * Provides persistent in-browser storage and query indexes for logs and alerts.
 * Automatically falls back to an in-memory store if IndexedDB throws an error
 * (e.g., in private browsing, sandboxed iframes, or restricted configurations).
 */

const DB_NAME = 'MiniSIEM_DB';
const DB_VERSION = 1;
const STORE_NAME = 'logs';

export class SIEMDatabase {
  constructor() {
    this.db = null;
    this.useFallback = false;
    this.fallbackLogs = [];
    this.initPromise = this.init();
  }

  /** Initialize the IndexedDB database */
  init() {
    return new Promise((resolve) => {
      try {
        if (!window.indexedDB) {
          console.warn('IndexedDB not supported in this browser. Falling back to In-Memory DB.');
          this.useFallback = true;
          resolve();
          return;
        }

        const request = indexedDB.open(DB_NAME, DB_VERSION);

        request.onupgradeneeded = (event) => {
          const db = event.target.result;
          if (!db.objectStoreNames.contains(STORE_NAME)) {
            const store = db.createObjectStore(STORE_NAME, { keyPath: 'id' });
            store.createIndex('timestamp', 'timestamp', { unique: false });
            store.createIndex('level', 'level', { unique: false });
            store.createIndex('sourceIP', 'sourceIP', { unique: false });
            store.createIndex('isAlert', 'isAlert', { unique: false });
            store.createIndex('threatType', 'threatType', { unique: false });
          }
        };

        request.onsuccess = (event) => {
          this.db = event.target.result;
          resolve();
        };

        request.onerror = (event) => {
          console.warn('IndexedDB open blocked/error:', event.target.error, '. Falling back to In-Memory DB.');
          this.useFallback = true;
          resolve(); // Resolve anyway to prevent bootstrap crash
        };
      } catch (err) {
        console.warn('Failed to initialize IndexedDB:', err, '. Falling back to In-Memory DB.');
        this.useFallback = true;
        resolve(); // Resolve to let main application boot
      }
    });
  }

  async ensureReady() {
    await this.initPromise;
  }

  /**
   * Helper to normalize a log entry schema
   */
  normalizeLog(log) {
    return {
      id: log.id || Math.random().toString(36).substring(2, 11),
      timestamp: log.timestamp || new Date().toISOString(),
      level: log.level || 'INFO', // INFO, WARN, ERROR, CRITICAL
      sourceIP: log.sourceIP || '127.0.0.1',
      message: log.message || '',
      service: log.service || 'System',
      isAlert: log.isAlert ? 1 : 0, // Store as number for index compatibility
      threatType: log.threatType || 'Normal', // Normal, SQLi, DDoS, Brute Force, Malicious Command
      anomalyScore: log.anomalyScore || 0.0,
      mitigated: log.mitigated ? 1 : 0,
      rulesTriggered: log.rulesTriggered || [],
      geolocation: log.geolocation || this.getRandomGeo(log.sourceIP)
    };
  }

  /**
   * Insert a log entry
   */
  async addLog(log) {
    await this.ensureReady();
    const logEntry = this.normalizeLog(log);

    if (this.useFallback) {
      this.fallbackLogs.unshift(logEntry);
      // Cap size to 1000 logs in fallback memory mode to prevent bloat
      if (this.fallbackLogs.length > 1000) {
        this.fallbackLogs.pop();
      }
      return logEntry;
    }

    return new Promise((resolve, reject) => {
      const transaction = this.db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      const request = store.add(logEntry);

      request.onsuccess = () => resolve(logEntry);
      request.onerror = () => reject(request.error);
    });
  }

  /** Bulk add logs */
  async addLogs(logsArray) {
    await this.ensureReady();
    const normalized = logsArray.map(log => this.normalizeLog(log));

    if (this.useFallback) {
      normalized.forEach(log => {
        this.fallbackLogs.unshift(log);
      });
      if (this.fallbackLogs.length > 1000) {
        this.fallbackLogs = this.fallbackLogs.slice(0, 1000);
      }
      return normalized;
    }

    return new Promise((resolve, reject) => {
      const transaction = this.db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      const inserted = [];

      transaction.oncomplete = () => resolve(inserted);
      transaction.onerror = () => reject(transaction.error);

      for (const logEntry of normalized) {
        store.add(logEntry);
        inserted.push(logEntry);
      }
    });
  }

  /** Retrieve logs with filters */
  async getLogs(filters = {}) {
    await this.ensureReady();
    
    const limit = filters.limit || 100;
    const offset = filters.offset || 0;
    const severity = filters.severity || 'ALL';
    const search = filters.search ? filters.search.toLowerCase() : '';
    const sourceIP = filters.sourceIP || '';
    const threatType = filters.threatType || 'ALL';
    const onlyAlerts = filters.onlyAlerts || false;

    // Fallback in-memory query evaluation
    if (this.useFallback) {
      const results = this.fallbackLogs.filter(log => {
        if (severity !== 'ALL' && log.level !== severity) return false;
        if (threatType !== 'ALL' && log.threatType !== threatType) return false;
        if (onlyAlerts && log.isAlert !== 1) return false;
        if (sourceIP && log.sourceIP !== sourceIP) return false;
        if (search) {
          const inMsg = log.message.toLowerCase().includes(search);
          const inService = log.service.toLowerCase().includes(search);
          const inIP = log.sourceIP.includes(search);
          const inThreat = log.threatType.toLowerCase().includes(search);
          if (!inMsg && !inService && !inIP && !inThreat) return false;
        }
        return true;
      });

      return results.slice(offset, offset + limit);
    }

    // Standard IndexedDB cursor query
    return new Promise((resolve, reject) => {
      const transaction = this.db.transaction([STORE_NAME], 'readonly');
      const store = transaction.objectStore(STORE_NAME);
      const results = [];
      const index = store.index('timestamp');
      const request = index.openCursor(null, 'prev');
      let skipped = 0;

      request.onsuccess = (event) => {
        const cursor = event.target.result;
        if (!cursor) {
          resolve(results);
          return;
        }

        const log = cursor.value;
        let match = true;

        if (severity !== 'ALL' && log.level !== severity) match = false;
        if (threatType !== 'ALL' && log.threatType !== threatType) match = false;
        if (onlyAlerts && log.isAlert !== 1) match = false;
        if (sourceIP && log.sourceIP !== sourceIP) match = false;
        if (search) {
          const inMsg = log.message.toLowerCase().includes(search);
          const inService = log.service.toLowerCase().includes(search);
          const inIP = log.sourceIP.includes(search);
          const inThreat = log.threatType.toLowerCase().includes(search);
          if (!inMsg && !inService && !inIP && !inThreat) match = false;
        }

        if (match) {
          if (skipped < offset) {
            skipped++;
          } else {
            results.push(log);
            if (results.length >= limit) {
              resolve(results);
              return;
            }
          }
        }

        cursor.continue();
      };

      request.onerror = () => reject(request.error);
    });
  }

  /** Update alert status */
  async updateLog(id, updates) {
    await this.ensureReady();

    // Map boolean options to database integers
    const normalizedUpdates = { ...updates };
    if ('isAlert' in updates) normalizedUpdates.isAlert = updates.isAlert ? 1 : 0;
    if ('mitigated' in updates) normalizedUpdates.mitigated = updates.mitigated ? 1 : 0;

    if (this.useFallback) {
      const logIdx = this.fallbackLogs.findIndex(l => l.id === id);
      if (logIdx === -1) {
        throw new Error('Log not found');
      }
      this.fallbackLogs[logIdx] = { ...this.fallbackLogs[logIdx], ...normalizedUpdates };
      return this.fallbackLogs[logIdx];
    }

    return new Promise((resolve, reject) => {
      const transaction = this.db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      const getReq = store.get(id);

      getReq.onsuccess = () => {
        const data = getReq.value;
        if (!data) {
          reject(new Error('Log not found'));
          return;
        }
        
        const updatedData = { ...data, ...normalizedUpdates };
        const putReq = store.put(updatedData);
        putReq.onsuccess = () => resolve(updatedData);
        putReq.onerror = () => reject(putReq.error);
      };
      getReq.onerror = () => reject(getReq.error);
    });
  }

  /** Clear all logs */
  async clearLogs() {
    await this.ensureReady();

    if (this.useFallback) {
      this.fallbackLogs = [];
      return;
    }

    return new Promise((resolve, reject) => {
      const transaction = this.db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      const request = store.clear();
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error);
    });
  }

  /** Get stats aggregation */
  async getStats() {
    await this.ensureReady();
    
    let totalLogs = 0;
    let totalAlerts = 0;
    let mitigatedAlerts = 0;
    const threatsDistribution = {};
    const severityDistribution = { INFO: 0, WARN: 0, ERROR: 0, CRITICAL: 0 };
    const hourlyActivity = Array(24).fill(0);
    const activeIPs = new Set();

    if (this.useFallback) {
      this.fallbackLogs.forEach(log => {
        totalLogs++;
        activeIPs.add(log.sourceIP);

        if (severityDistribution[log.level] !== undefined) {
          severityDistribution[log.level]++;
        }

        if (log.threatType) {
          threatsDistribution[log.threatType] = (threatsDistribution[log.threatType] || 0) + 1;
        }

        if (log.isAlert === 1) {
          totalAlerts++;
          if (log.mitigated === 1) {
            mitigatedAlerts++;
          }
        }

        const date = new Date(log.timestamp);
        const hour = date.getHours();
        hourlyActivity[hour]++;
      });

      return {
        totalLogs,
        totalAlerts,
        mitigatedAlerts,
        threatsDistribution,
        severityDistribution,
        hourlyActivity,
        activeIPsCount: activeIPs.size
      };
    }

    return new Promise((resolve, reject) => {
      const transaction = this.db.transaction([STORE_NAME], 'readonly');
      const store = transaction.objectStore(STORE_NAME);

      const request = store.openCursor();
      request.onsuccess = (event) => {
        const cursor = event.target.result;
        if (!cursor) {
          resolve({
            totalLogs,
            totalAlerts,
            mitigatedAlerts,
            threatsDistribution,
            severityDistribution,
            hourlyActivity,
            activeIPsCount: activeIPs.size
          });
          return;
        }

        const log = cursor.value;
        totalLogs++;
        activeIPs.add(log.sourceIP);

        if (severityDistribution[log.level] !== undefined) {
          severityDistribution[log.level]++;
        }

        if (log.threatType) {
          threatsDistribution[log.threatType] = (threatsDistribution[log.threatType] || 0) + 1;
        }

        if (log.isAlert === 1) {
          totalAlerts++;
          if (log.mitigated === 1) {
            mitigatedAlerts++;
          }
        }

        const date = new Date(log.timestamp);
        const hour = date.getHours();
        hourlyActivity[hour]++;

        cursor.continue();
      };
      request.onerror = () => reject(request.error);
    });
  }

  /** Helper to generate simulated GeoIP coordinate based on IP */
  getRandomGeo(ip) {
    if (ip === '127.0.0.1' || ip.startsWith('192.168.') || ip.startsWith('10.')) {
      return { country: 'Local Network', lat: 37.7749, lon: -122.4194 };
    }
    
    const bytes = ip.split('.').map(Number);
    if (bytes.length < 4 || bytes.some(isNaN)) {
      return { country: 'Unknown', lat: 0, lon: 0 };
    }
    const seed = bytes[0] + bytes[1] + bytes[2] + bytes[3];
    
    const countries = [
      { name: 'United States', lat: 37.0902, lon: -95.7129 },
      { name: 'China', lat: 35.8617, lon: 104.1954 },
      { name: 'Russia', lat: 61.5240, lon: 105.3188 },
      { name: 'Germany', lat: 51.1657, lon: 10.4515 },
      { name: 'Netherlands', lat: 52.1326, lon: 5.2913 },
      { name: 'Brazil', lat: -14.2350, lon: -51.9253 },
      { name: 'India', lat: 20.5937, lon: 78.9629 },
      { name: 'Ukraine', lat: 48.3794, lon: 31.1656 },
      { name: 'North Korea', lat: 40.3399, lon: 127.5101 },
      { name: 'Iran', lat: 32.4279, lon: 53.6880 }
    ];
    
    const index = seed % countries.length;
    const country = countries[index];
    
    const latNoise = ((seed % 10) - 5) * 0.8;
    const lonNoise = (((seed * 3) % 10) - 5) * 0.8;
    
    return {
      country: country.name,
      lat: country.lat + latNoise,
      lon: country.lon + lonNoise
    };
  }
}

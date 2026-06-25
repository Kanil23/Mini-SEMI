/**
 * Mini SIEM — Main Application Coordinator
 * Bootstraps the database, ML engine, and sidebar menu. Coordinates log ingestion,
 * rule matching, and real-time dashboard visualizations.
 */

import './styles/index.css';
import './styles/animations.css';

import { SIEMDatabase } from './db/indexedDB.js';
import { mlEngine } from './ml/engine.js';

import { Sidebar } from './components/sidebar.js';
import { OverviewPanel } from './components/overview.js';
import { LogExplorerPanel } from './components/log-explorer.js';
import { MLManagerPanel } from './components/ml-manager.js';
import { AlertCenterPanel } from './components/alert-center.js';
import { RulesEnginePanel } from './components/rules-engine.js';
import { SensorAgentPanel } from './components/sensor-agent.js';

class MiniSIEMApp {
  constructor() {
    this.db = new SIEMDatabase();
    this.activeTab = 'overview';
    this.ingestedSinceLastTick = 0;
    
    // Components
    this.sidebar = null;
    this.panels = {};
    
    // Ingestion state
    this.recentLogsBuffer = []; // Cache of last 100 logs in memory for fast ML context
    
    this.init();
  }

  async init() {
    // Wait for DB setup
    await this.db.ensureReady();

    const app = document.getElementById('app');
    app.className = 'siem-container scan-line-overlay';

    // Renders the background matrix/binary rain style decoration
    this.renderMatrixRain(app);

    // 1. Create Sidebar
    this.sidebar = new Sidebar(app, {
      activeTab: this.activeTab,
      onTabChange: (tabId) => this.switchTab(tabId)
    });

    // 2. Create Main Area
    const main = document.createElement('main');
    main.className = 'main-content';
    app.appendChild(main);

    // 3. Create Header
    this.renderHeader(main);

    // 4. Create Panels Area
    this.panelsContainer = document.createElement('div');
    this.panelsContainer.style.cssText = 'flex:1; position:relative; overflow:hidden;';
    main.appendChild(this.panelsContainer);

    // 5. Initialize Views
    this.panels.overview = new OverviewPanel(this.panelsContainer, {
      db: this.db,
      onNavigate: (tabId) => this.sidebar.setActiveTab(tabId)
    });
    this.panels.logs = new LogExplorerPanel(this.panelsContainer, { db: this.db });
    this.panels.ml = new MLManagerPanel(this.panelsContainer, { db: this.db });
    this.panels.alerts = new AlertCenterPanel(this.panelsContainer, {
      db: this.db,
      onAlertMitigated: () => this.refreshSidebarStats()
    });
    this.panels.rules = new RulesEnginePanel(this.panelsContainer);
    this.panels.sensors = new SensorAgentPanel(this.panelsContainer, {
      onLogsGenerated: (logs) => this.ingestLogs(logs)
    });

    // Show initial tab
    this.switchTab(this.activeTab);

    // Create Toast notification banner stack
    this.toastStack = document.createElement('div');
    this.toastStack.className = 'alert-banner-stack';
    document.body.appendChild(this.toastStack);

    // Seed initial logs if database is completely empty
    await this.seedInitialLogs();

    // Start Ingestion Pollers
    this.startIngestionLoops();

    // Listen to global custom events
    document.addEventListener('firewall-rule-fired', (e) => {
      const blockedIP = e.detail;
      this.spawnSystemWarning(`FIREWALL BLOCKADE: Blacklisted host IP ${blockedIP} on Edge routers.`);
    });

    if (this.db.useFallback) {
      setTimeout(() => {
        this.spawnSystemWarning('DATA STORAGE SIGNAL: Browser settings block persistent database. Running in temporary In-Memory database fallback mode.');
      }, 1000);
    }

    this.refreshSidebarStats();
  }

  renderHeader(container) {
    const header = document.createElement('header');
    header.className = 'header';
    header.innerHTML = `
      <div class="header-title">
        <h2 id="header-page-title" style="font-family:'Orbitron';">SOC Security Center</h2>
      </div>
      <div class="header-controls">
        <button id="btn-trigger-panic" class="btn btn-danger" style="font-size:0.75rem;">
          <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16.01"/></svg>
          Simulate Ransomware Incident
        </button>
        <div style="font-size: 0.8rem; color: var(--text-secondary); border-left: 1px solid var(--border-glow); padding-left: 16px;">
          Sensor Node: <span style="color:var(--accent-cyan); font-weight:600;">ONLINE</span>
        </div>
      </div>
    `;
    
    container.appendChild(header);

    // Ransomware simulator
    document.getElementById('btn-trigger-panic').addEventListener('click', () => {
      this.spawnRansomwareThreat();
    });
  }

  switchTab(tabId) {
    this.activeTab = tabId;
    
    // Hide all panels
    Object.keys(this.panels).forEach(key => {
      this.panels[key].el.classList.remove('active');
    });

    // Show active panel
    if (this.panels[tabId]) {
      this.panels[tabId].el.classList.add('active');
      
      // Update header title
      const titleMap = {
        overview: 'SOC Security Center',
        logs: 'Log Ingestion Stream Explorer',
        ml: 'Machine Learning Model Controller',
        alerts: 'Threat Mitigation Triage',
        rules: 'Correlation Rules Compiler',
        sensors: 'Log Collection Sensor Agents'
      };
      document.getElementById('header-page-title').innerText = titleMap[tabId] || 'SOC Security Center';

      // Immediate refresh for tab specific loads
      if (tabId === 'logs') this.panels.logs.refreshLogs();
      if (tabId === 'alerts') this.panels.alerts.loadAlerts();
    }
  }

  /** Seeds realistic mock log data so the dashboard doesn't look empty at startup */
  async seedInitialLogs() {
    const stats = await this.db.getStats();
    if (stats.totalLogs > 0) {
      // Already has logs, sync buffer
      this.recentLogsBuffer = await this.db.getLogs({ limit: 100 });
      return;
    }

    this.spawnSystemWarning('Seeding historical security log records into database...');

    const initialLogs = [];
    const now = new Date();
    
    // Generate 40 logs spread over the last 1 hour
    for (let i = 40; i > 0; i--) {
      const timestamp = new Date(now.getTime() - i * 90 * 1000).toISOString();
      
      // Mostly normal logs, 2 mock threat warnings
      if (i === 15) {
        initialLogs.push({
          timestamp,
          sourceIP: '185.190.140.23',
          service: 'auth_service',
          message: 'ssh2: authentication failure for user admin from 185.190.140.23 port 4912 ssh2',
          level: 'WARN'
        });
      } else if (i === 5) {
        initialLogs.push({
          timestamp,
          sourceIP: '203.0.113.195',
          service: 'db_engine',
          message: 'GET /product.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users',
          level: 'ERROR'
        });
      } else {
        const services = ['web_server', 'db_engine', 'vpn_gateway', 'auth_service'];
        const msgs = [
          'GET /api/v1/health HTTP/1.1 200 - OK',
          'SQL Query Completed: SELECT * FROM items LIMIT 10',
          'VPN Session opened for user kanil - Tunnel established',
          'CRON job executed successfully: backup_configs',
          'GET /dashboard HTTP/1.1 200 - Chrome'
        ];
        initialLogs.push({
          timestamp,
          sourceIP: `192.168.1.${10 + (i % 20)}`,
          service: services[i % services.length],
          message: msgs[i % msgs.length],
          level: 'INFO'
        });
      }
    }

    await this.ingestLogs(initialLogs);
  }

  /**
   * Central Ingestion Engine for all logs (simulated + external API)
   */
  async ingestLogs(logsArray) {
    const processedLogs = [];

    for (const log of logsArray) {
      this.ingestedSinceLastTick++;
      
      // Get recent logs from same IP in memory buffer for ML context
      const ipHistory = this.recentLogsBuffer.filter(r => r.sourceIP === log.sourceIP);

      // 1. Run Machine Learning analysis
      const mlResult = mlEngine.analyzeLog(log, ipHistory);

      // 2. Run Custom Regex Rules Engine
      const customRulesFired = this.panels.rules 
        ? this.panels.rules.evaluateRules(log) 
        : [];

      // Combine alerts state
      let level = log.level || mlResult.suggestedLevel;
      let isAlert = mlResult.isAlert || customRulesFired.length > 0;
      let threatType = mlResult.predictedClass;
      let rulesTriggered = [...mlResult.rulesTriggered];

      if (customRulesFired.length > 0) {
        isAlert = true;
        // Elevate level to maximum triggered custom rule level
        const customLevels = customRulesFired.map(r => r.level);
        if (customLevels.includes('CRITICAL')) level = 'CRITICAL';
        else if (customLevels.includes('ERROR') && level !== 'CRITICAL') level = 'ERROR';
        else if (customLevels.includes('WARN') && level === 'INFO') level = 'WARN';
        
        customRulesFired.forEach(r => {
          rulesTriggered.push(r.name);
          if (threatType === 'Normal') {
            threatType = 'Policy Violation';
          }
        });
      }

      // 3. Construct processed log entry
      const processedLog = {
        ...log,
        level,
        isAlert,
        threatType,
        anomalyScore: mlResult.anomalyScore,
        rulesTriggered,
        mitigated: false
      };

      // 4. Save to IndexedDB
      const saved = await this.db.addLog(processedLog);
      processedLogs.push(saved);

      // 5. Update fast memory cache buffer (maintain max 100)
      this.recentLogsBuffer.unshift(saved);
      if (this.recentLogsBuffer.length > 100) {
        this.recentLogsBuffer.pop();
      }

      // 6. Alert triggers
      if (saved.isAlert === 1) {
        // Trigger neon toast notification
        this.spawnAlertToast(saved);

        // If on overview tab, trigger the global attack SVG map project trail
        if (this.activeTab === 'overview' && this.panels.overview) {
          this.panels.overview.triggerAttackAnimation(
            saved.geolocation.country, 
            saved.sourceIP, 
            saved.threatType
          );
        }
      }
    }

    // Refresh UI log views
    if (this.activeTab === 'logs' && this.panels.logs) {
      this.panels.logs.refreshLogs();
    }
    
    this.refreshSidebarStats();
  }

  startIngestionLoops() {
    // 1. Calculate and update EPS chart every 1 second
    setInterval(() => {
      const eps = this.ingestedSinceLastTick;
      this.ingestedSinceLastTick = 0;
      
      if (this.panels.overview) {
        this.panels.overview.setEPS(eps);
      }
    }, 1000);

    // 2. Poll external log serverless API route every 2 seconds
    setInterval(async () => {
      try {
        const response = await fetch('/api/logs');
        if (response.ok) {
          const externalLogs = await response.json();
          if (externalLogs && externalLogs.length > 0) {
            console.log(`[SIEM Ingestion] Fetched ${externalLogs.length} external logs from API.`);
            this.ingestLogs(externalLogs);
          }
        }
      } catch (err) {
        // Fail silently to prevent console spam when running local
        // console.warn('Collector REST API unavailable:', err.message);
      }
    }, 2000);
  }

  async refreshSidebarStats() {
    const stats = await this.db.getStats();
    this.sidebar.updateStats(stats.totalLogs, stats.totalAlerts);
  }

  spawnAlertToast(log) {
    const toast = document.createElement('div');
    toast.className = 'alert-toast';
    
    let borderCol = 'var(--color-warn)';
    if (log.level === 'CRITICAL') borderCol = 'var(--color-critical)';
    else if (log.level === 'ERROR') borderCol = 'var(--color-error)';
    
    toast.style.borderLeftColor = borderCol;

    toast.innerHTML = `
      <div class="alert-toast-header">
        <span class="alert-toast-title" style="color:${borderCol};">[!] SECURITY THREAT DETECTED</span>
        <button class="alert-toast-close">&times;</button>
      </div>
      <div style="font-size:0.8rem; color:var(--text-primary); font-weight:600; margin-top:2px;">
        ${log.threatType} Threat Alert Incurred
      </div>
      <div style="font-size:0.75rem; color:var(--text-secondary); margin-top:2px; font-family:'JetBrains Mono'; font-size:0.7rem;">
        IP: ${log.sourceIP} | Node: ${log.service}
      </div>
    `;

    toast.querySelector('.alert-toast-close').addEventListener('click', () => {
      toast.remove();
    });

    this.toastStack.appendChild(toast);

    // Auto dismiss after 6 seconds
    setTimeout(() => {
      if (toast.parentNode) {
        toast.remove();
      }
    }, 6000);
  }

  spawnSystemWarning(msg) {
    const toast = document.createElement('div');
    toast.className = 'alert-toast';
    toast.style.borderLeftColor = 'var(--accent-cyan)';
    
    toast.innerHTML = `
      <div class="alert-toast-header">
        <span class="alert-toast-title" style="color:var(--accent-cyan);">[i] SYSTEM SIGNAL</span>
        <button class="alert-toast-close">&times;</button>
      </div>
      <div style="font-size:0.75rem; color:var(--text-primary); margin-top:4px; font-family:'JetBrains Mono';">
        ${msg}
      </div>
    `;

    toast.querySelector('.alert-toast-close').addEventListener('click', () => {
      toast.remove();
    });

    this.toastStack.appendChild(toast);
    setTimeout(() => { if (toast.parentNode) toast.remove(); }, 5000);
  }

  spawnRansomwareThreat() {
    const randomIP = '91.220.101.99';
    this.spawnSystemWarning('CRITICAL DRILL ACTIVATED: Simulating network Ransomware spreading attack...');
    
    const ransomwareLogs = [
      {
        timestamp: new Date().toISOString(),
        sourceIP: randomIP,
        service: 'system_kernel',
        message: 'ALERT: Unauthorized volume encryption service spawned. Process ID 8844 executable /tmp/cryptor.bin',
        level: 'CRITICAL'
      },
      {
        timestamp: new Date().toISOString(),
        sourceIP: randomIP,
        service: 'vpn_gateway',
        message: 'Ransomware threat: bulk file modification loop detected. Target: /home/admin/documents/',
        level: 'CRITICAL'
      },
      {
        timestamp: new Date().toISOString(),
        sourceIP: randomIP,
        service: 'system_kernel',
        message: 'Ransomware alert: shadow copies deleted via cmd command "vssadmin.exe delete shadows /all /quiet"',
        level: 'CRITICAL'
      }
    ];

    // Ingest with delay
    ransomwareLogs.forEach((log, index) => {
      setTimeout(() => {
        this.ingestLogs([log]);
      }, index * 800);
    });
  }

  renderMatrixRain(container) {
    const canvas = document.createElement('canvas');
    canvas.className = 'matrix-rain-canvas';
    container.appendChild(canvas);

    const ctx = canvas.getContext('2d');
    
    const resizeCanvas = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    };
    
    window.addEventListener('resize', resizeCanvas);
    resizeCanvas();

    const chars = '01';
    const fontSize = 10;
    const columns = canvas.width / fontSize;
    const drops = Array(Math.floor(columns)).fill(1);

    const draw = () => {
      ctx.fillStyle = 'rgba(6, 6, 12, 0.05)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      ctx.fillStyle = '#9d4edd'; // Purple code rain
      ctx.font = fontSize + 'px monospace';

      for (let i = 0; i < drops.length; i++) {
        const text = chars.charAt(Math.floor(Math.random() * chars.length));
        ctx.fillText(text, i * fontSize, drops[i] * fontSize);

        if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) {
          drops[i] = 0;
        }
        drops[i]++;
      }
    };

    setInterval(draw, 40);
  }
}

// Instantiate SIEM Application
new MiniSIEMApp();

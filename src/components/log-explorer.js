/**
 * Mini SIEM Log Explorer Component
 * Renders search bar, filters, page routing, live-stream toggling,
 * database purge buttons, and lists logs.
 */

export class LogExplorerPanel {
  constructor(container, options = {}) {
    this.container = container;
    this.db = options.db;
    
    this.limit = 20;
    this.page = 0;
    this.currentSearch = '';
    this.currentSeverity = 'ALL';
    this.currentThreat = 'ALL';
    this.onlyAlerts = false;
    this.liveStreamActive = true;
    
    this.render();
    this.startLivePoller();
  }

  render() {
    this.el = document.createElement('div');
    this.el.className = 'page-view fade-in';
    this.el.id = 'page-logs';

    this.el.innerHTML = `
      <div class="card" style="margin-bottom: 24px;">
        <div class="card-title">Filter System Logs</div>
        
        <!-- Filter Bar -->
        <div class="filter-bar">
          <div class="search-input-wrapper">
            <input type="text" id="log-search-input" class="search-input" placeholder="Search by message, IP, service or threats..." />
            <svg class="search-icon-svg" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" /></svg>
          </div>

          <select id="log-severity-filter" class="select-input">
            <option value="ALL">All Severities</option>
            <option value="INFO">INFO</option>
            <option value="WARN">WARN</option>
            <option value="ERROR">ERROR</option>
            <option value="CRITICAL">CRITICAL</option>
          </select>

          <select id="log-threat-filter" class="select-input">
            <option value="ALL">All Threat Types</option>
            <option value="Normal">Normal Traffic</option>
            <option value="SQL Injection">SQL Injection</option>
            <option value="SSH Brute Force">SSH Brute Force</option>
            <option value="DDoS Attack">DDoS Attack</option>
            <option value="RCE Command">RCE Command</option>
          </select>

          <!-- Live Stream Toggle -->
          <div style="display:flex; align-items:center; gap:8px;">
            <span style="font-size:0.85rem; color:var(--text-secondary);">Live Stream</span>
            <label class="switch">
              <input type="checkbox" id="log-live-toggle" checked>
              <span class="slider"></span>
            </label>
          </div>

          <!-- Purge DB -->
          <button id="btn-purge-db" class="btn btn-danger" style="margin-left:auto; font-size:0.75rem; padding:8px 12px; gap:4px;">
            <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg>
            Purge Logs
          </button>
        </div>
      </div>

      <!-- Logs Grid -->
      <div class="card">
        <div class="log-table-container">
          <table class="log-table">
            <thead>
              <tr>
                <th style="width: 15%;">Timestamp</th>
                <th style="width: 15%;">Source IP</th>
                <th style="width: 12%;">Service</th>
                <th style="width: 40%;">Log Message</th>
                <th style="width: 10%;">Threat Type</th>
                <th style="width: 8%;">Level</th>
              </tr>
            </thead>
            <tbody id="logs-table-body">
              <tr>
                <td colspan="6" style="text-align: center; color: var(--text-muted); padding: 32px;">Initializing local logs stream...</td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- Pagination -->
        <div style="display:flex; justify-content:space-between; align-items:center; margin-top:20px;">
          <span id="logs-page-indicator" style="font-size: 0.8rem; color:var(--text-muted);">Page 1</span>
          <div style="display:flex; gap:10px;">
            <button id="btn-logs-prev" class="btn" style="padding: 6px 12px; font-size:0.75rem;">&larr; Prev</button>
            <button id="btn-logs-next" class="btn" style="padding: 6px 12px; font-size:0.75rem;">Next &rarr;</button>
          </div>
        </div>
      </div>
    `;

    this.container.appendChild(this.el);
    this.initEventListeners();
  }

  initEventListeners() {
    const search = document.getElementById('log-search-input');
    const severity = document.getElementById('log-severity-filter');
    const threat = document.getElementById('log-threat-filter');
    const live = document.getElementById('log-live-toggle');
    const purge = document.getElementById('btn-purge-db');
    const prev = document.getElementById('btn-logs-prev');
    const next = document.getElementById('btn-logs-next');

    search.addEventListener('input', (e) => {
      this.currentSearch = e.target.value;
      this.page = 0;
      this.refreshLogs();
    });

    severity.addEventListener('change', (e) => {
      this.currentSeverity = e.target.value;
      this.page = 0;
      this.refreshLogs();
    });

    threat.addEventListener('change', (e) => {
      this.currentThreat = e.target.value;
      this.page = 0;
      this.refreshLogs();
    });

    live.addEventListener('change', (e) => {
      this.liveStreamActive = e.target.checked;
    });

    purge.addEventListener('click', async () => {
      if (confirm('Are you sure you want to purge all stored logs from the database?')) {
        await this.db.clearLogs();
        this.page = 0;
        this.refreshLogs();
      }
    });

    prev.addEventListener('click', () => {
      if (this.page > 0) {
        this.page--;
        this.refreshLogs();
      }
    });

    next.addEventListener('click', () => {
      this.page++;
      this.refreshLogs();
    });
  }

  startLivePoller() {
    this.pollInterval = setInterval(() => {
      if (this.el.classList.contains('active') && this.liveStreamActive && this.page === 0) {
        this.refreshLogs();
      }
    }, 1500);
  }

  destroy() {
    clearInterval(this.pollInterval);
  }

  async refreshLogs() {
    const tbody = document.getElementById('logs-table-body');
    if (!tbody) return;

    const queryFilters = {
      limit: this.limit,
      offset: this.page * this.limit,
      severity: this.currentSeverity,
      threatType: this.currentThreat,
      search: this.currentSearch,
      onlyAlerts: this.onlyAlerts
    };

    const logs = await this.db.getLogs(queryFilters);
    
    // Disable next button if count is less than page limit
    document.getElementById('btn-logs-prev').disabled = this.page === 0;
    document.getElementById('btn-logs-next').disabled = logs.length < this.limit;
    document.getElementById('logs-page-indicator').innerText = `Page ${this.page + 1}`;

    if (logs.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" style="text-align: center; color: var(--text-muted); padding: 40px;">
            ${this.page > 0 ? 'No more logs on this page.' : 'No logs match your filter criteria.'}
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = logs.map(log => {
      const date = new Date(log.timestamp);
      const timeStr = date.toLocaleTimeString() + '.' + String(date.getMilliseconds()).padStart(3, '0');
      
      let badgeClass = 'badge-info';
      if (log.level === 'WARN') badgeClass = 'badge-warn';
      else if (log.level === 'ERROR') badgeClass = 'badge-error';
      else if (log.level === 'CRITICAL') badgeClass = 'badge-critical';

      let threatColor = 'var(--text-secondary)';
      if (log.threatType === 'SQL Injection') threatColor = 'var(--color-error)';
      else if (log.threatType === 'SSH Brute Force') threatColor = 'var(--color-warn)';
      else if (log.threatType === 'DDoS Attack') threatColor = 'var(--color-critical)';
      else if (log.threatType === 'RCE Command') threatColor = 'var(--accent-purple)';

      const isThreatRow = log.isAlert === 1 ? 'alert-threat' : '';

      return `
        <tr class="log-row ${isThreatRow}" onclick="document.dispatchEvent(new CustomEvent('inspect-log', {detail: '${log.id}'}))">
          <td><span class="terminal-text" style="color:var(--text-secondary); font-size:0.8rem;">${timeStr}</span></td>
          <td><span class="terminal-text" style="font-size:0.8rem;">${log.sourceIP}</span></td>
          <td><span class="terminal-text" style="color:var(--accent-cyan); font-size:0.8rem;">${log.service}</span></td>
          <td><span class="terminal-text" style="font-size:0.8rem; word-break:break-all;">${this.escapeHtml(log.message)}</span></td>
          <td><span class="terminal-text" style="color:${threatColor}; font-size:0.85rem; font-weight:600;">${log.threatType}</span></td>
          <td><span class="badge ${badgeClass}">${log.level}</span></td>
        </tr>
      `;
    }).join('');
  }

  escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }
}

/**
 * Mini SIEM Alert Center Component
 * Lists security threat logs, manages mitigation states,
 * and allows IP block commands.
 */

export class AlertCenterPanel {
  constructor(container, options = {}) {
    this.container = container;
    this.db = options.db;
    this.onAlertMitigated = options.onAlertMitigated || (() => {});
    
    this.currentFilter = 'ALL'; // ALL, ACTIVE, MITIGATED
    this.selectedAlertId = null;

    this.render();
    this.loadAlerts();

    // Listen to custom inspect-log event
    document.addEventListener('inspect-log', (e) => {
      this.selectedAlertId = e.detail;
      this.openDrawer(e.detail);
    });
  }

  render() {
    this.el = document.createElement('div');
    this.el.className = 'page-view fade-in';
    this.el.id = 'page-alerts';

    this.el.innerHTML = `
      <div class="card" style="margin-bottom: 24px;">
        <div class="card-title">Alert Triage Control</div>
        <div class="filter-bar">
          <button class="btn btn-primary active" id="btn-alert-filter-all" style="font-size:0.75rem; padding:6px 12px;">All Alerts</button>
          <button class="btn" id="btn-alert-filter-active" style="font-size:0.75rem; padding:6px 12px; color:var(--color-critical);">Active Threats</button>
          <button class="btn" id="btn-alert-filter-mitigated" style="font-size:0.75rem; padding:6px 12px; color:var(--accent-cyan);">Mitigated Incidents</button>
        </div>
      </div>

      <!-- Alerts List Grid -->
      <div class="card">
        <div class="log-table-container">
          <table class="log-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Source IP</th>
                <th>Target Service</th>
                <th>Threat Classification</th>
                <th>Anomaly Score</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody id="alerts-table-body">
              <tr>
                <td colspan="6" style="text-align: center; color: var(--text-muted); padding: 32px;">Loading alerts history...</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Log Details Modal Drawer -->
      <div id="alert-drawer" class="drawer">
        <div class="drawer-header">
          <h3 id="drawer-title" style="font-family:'Orbitron';">Log Detail Inspector</h3>
          <button class="drawer-close" id="btn-drawer-close">&times;</button>
        </div>
        <div class="drawer-content" id="drawer-content-body">
          <!-- Populated programmatically -->
        </div>
      </div>
    `;

    this.container.appendChild(this.el);
    this.initEventListeners();
  }

  initEventListeners() {
    const btnAll = document.getElementById('btn-alert-filter-all');
    const btnActive = document.getElementById('btn-alert-filter-active');
    const btnMitigated = document.getElementById('btn-alert-filter-mitigated');
    const drawerClose = document.getElementById('btn-drawer-close');

    const setFilter = (filter, activeBtn) => {
      this.currentFilter = filter;
      [btnAll, btnActive, btnMitigated].forEach(btn => btn.classList.remove('btn-primary', 'active'));
      activeBtn.classList.add('btn-primary', 'active');
      this.loadAlerts();
    };

    btnAll.addEventListener('click', () => setFilter('ALL', btnAll));
    btnActive.addEventListener('click', () => setFilter('ACTIVE', btnActive));
    btnMitigated.addEventListener('click', () => setFilter('MITIGATED', btnMitigated));

    drawerClose.addEventListener('click', () => {
      document.getElementById('alert-drawer').classList.remove('open');
    });
  }

  async loadAlerts() {
    const tbody = document.getElementById('alerts-table-body');
    if (!tbody) return;

    const allAlerts = await this.db.getLogs({
      onlyAlerts: true,
      limit: 100
    });

    // Filter alerts locally based on triage state
    let filtered = allAlerts;
    if (this.currentFilter === 'ACTIVE') {
      filtered = allAlerts.filter(a => a.mitigated === 0);
    } else if (this.currentFilter === 'MITIGATED') {
      filtered = allAlerts.filter(a => a.mitigated === 1);
    }

    if (filtered.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" style="text-align: center; color: var(--text-muted); padding: 40px;">No alerts match this filter status.</td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = filtered.map(alert => {
      const date = new Date(alert.timestamp).toLocaleTimeString();
      let badgeClass = 'badge-warn';
      if (alert.level === 'CRITICAL') badgeClass = 'badge-critical';
      else if (alert.level === 'ERROR') badgeClass = 'badge-error';

      const statusBadge = alert.mitigated === 1
        ? `<span class="badge" style="background:rgba(56, 176, 0, 0.15); color:var(--color-normal); border: 1px solid rgba(56,176,0,0.3)">Mitigated</span>`
        : `<span class="badge badge-critical alarm-pulse" style="animation:pulse-red 1.5s infinite;">Active Threat</span>`;

      return `
        <tr class="log-row alert-threat" onclick="document.dispatchEvent(new CustomEvent('inspect-log', {detail: '${alert.id}'}))">
          <td><span class="terminal-text" style="color:var(--text-secondary); font-size:0.85rem;">${date}</span></td>
          <td><span class="terminal-text" style="font-size:0.85rem;">${alert.sourceIP} (${alert.geolocation.country})</span></td>
          <td><span class="terminal-text" style="color:var(--accent-cyan); font-size:0.85rem;">${alert.service}</span></td>
          <td><span class="badge ${badgeClass}">${alert.threatType}</span></td>
          <td>
            <div class="anomaly-bar-wrapper" title="Anomaly Score: ${(alert.anomalyScore * 100).toFixed(0)}%">
              <div class="anomaly-bar" style="width:${alert.anomalyScore * 100}%; background-color:${alert.level === 'CRITICAL' ? 'var(--color-critical)' : 'var(--color-error)'};"></div>
            </div>
          </td>
          <td>${statusBadge}</td>
        </tr>
      `;
    }).join('');
  }

  async openDrawer(logId) {
    const drawer = document.getElementById('alert-drawer');
    const content = document.getElementById('drawer-content-body');
    if (!drawer || !content) return;

    // Load full details from DB
    const results = await this.db.getLogs({ limit: 1000 });
    const log = results.find(l => l.id === logId);

    if (!log) return;

    drawer.classList.add('open');

    // Threat details metadata
    const detailActions = log.isAlert === 1 && log.mitigated === 0
      ? `
        <div style="display:flex; gap:10px; margin-top:20px;">
          <button id="btn-mitigate" class="btn btn-primary" style="flex:1; justify-content:center;">Resolve Incident</button>
          <button id="btn-block-ip" class="btn btn-danger" style="flex:1; justify-content:center;">Block IP Address</button>
        </div>
      `
      : log.isAlert === 1 && log.mitigated === 1
        ? `<div style="text-align:center; color:var(--color-normal); font-weight:600; padding:12px; background:rgba(56, 176, 0, 0.1); border: 1px solid rgba(56,176,0,0.2); border-radius:6px;">This threat incident has been mitigated and resolved.</div>`
        : `<div style="color:var(--text-secondary); text-align:center;">Normal operational event. No actions required.</div>`;

    let levelBadge = 'badge-info';
    if (log.level === 'WARN') levelBadge = 'badge-warn';
    else if (log.level === 'ERROR') levelBadge = 'badge-error';
    else if (log.level === 'CRITICAL') levelBadge = 'badge-critical';

    content.innerHTML = `
      <div class="detail-section">
        <span class="detail-label">Incident Level / Classification</span>
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <span class="badge ${levelBadge}" style="font-size:0.85rem;">${log.level}</span>
          <span style="font-family:'Orbitron'; font-weight:700; color:var(--accent-purple);">${log.threatType}</span>
        </div>
      </div>

      <div class="detail-section">
        <span class="detail-label">Timestamp</span>
        <span class="detail-value terminal-text">${new Date(log.timestamp).toLocaleString()}</span>
      </div>

      <div class="detail-section">
        <span class="detail-label">Source Node</span>
        <span class="detail-value terminal-text" style="font-weight:600;">${log.sourceIP}</span>
        <span style="font-size:0.75rem; color:var(--text-secondary);">GeoIP Location: ${log.geolocation.country} (Lat: ${log.geolocation.lat.toFixed(4)}, Lon: ${log.geolocation.lon.toFixed(4)})</span>
      </div>

      <div class="detail-section">
        <span class="detail-label">Target Service</span>
        <span class="detail-value terminal-text" style="color:var(--accent-cyan); font-weight:600;">${log.service}</span>
      </div>

      <div class="detail-section">
        <span class="detail-label">Machine Learning Inference</span>
        <div style="display:flex; justify-content:space-between; font-size:0.8rem; color:var(--text-secondary);">
          <span>Anomaly Score:</span>
          <span class="terminal-text" style="color:var(--color-error); font-weight:700;">${log.anomalyScore.toFixed(3)}</span>
        </div>
        <div class="anomaly-bar-wrapper" style="width:100%; height:6px;">
          <div class="anomaly-bar" style="width:${log.anomalyScore * 100}%; background-color:${log.isAlert === 1 ? 'var(--color-critical)' : 'var(--color-normal)'};"></div>
        </div>
      </div>

      <div class="detail-section">
        <span class="detail-label">Raw Payload Message</span>
        <div class="detail-payload">${this.escapeHtml(log.message)}</div>
      </div>

      ${log.rulesTriggered && log.rulesTriggered.length > 0 ? `
        <div class="detail-section">
          <span class="detail-label">Correlated Rules Triggered</span>
          <div style="display:flex; flex-direction:column; gap:4px;">
            ${log.rulesTriggered.map(r => `<span style="font-size:0.75rem; color:var(--color-error); font-weight:500;">&bull; ${r}</span>`).join('')}
          </div>
        </div>
      ` : ''}

      <!-- Mitigation Actions -->
      <div style="margin-top:20px; border-top:1px solid var(--border-glow); padding-top:20px;">
        <span class="detail-label">Incident Mitigation Drawer</span>
        ${detailActions}
      </div>
    `;

    // Bind actions
    if (log.isAlert === 1 && log.mitigated === 0) {
      document.getElementById('btn-mitigate').addEventListener('click', async () => {
        await this.db.updateLog(logId, { mitigated: true });
        this.loadAlerts();
        this.openDrawer(logId);
        this.onAlertMitigated();
      });

      document.getElementById('btn-block-ip').addEventListener('click', async () => {
        alert(`Mitigation Execution: Firing active firewall blockade rule. Access from IP ${log.sourceIP} has been blacklisted on Gateway routers.`);
        await this.db.updateLog(logId, { mitigated: true });
        
        // Push firewall trigger message
        document.dispatchEvent(new CustomEvent('firewall-rule-fired', { detail: log.sourceIP }));

        this.loadAlerts();
        this.openDrawer(logId);
        this.onAlertMitigated();
      });
    }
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

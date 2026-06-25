/**
 * Mini SIEM Overview Dashboard Component
 * Renders animated gauge indicators, live EPS sparklines, SVG threat doughnut,
 * and a high-tech animated SVG cyber attack map.
 */

export class OverviewPanel {
  constructor(container, options = {}) {
    this.container = container;
    this.db = options.db;
    this.onNavigate = options.onNavigate || (() => {});
    
    this.epsHistory = Array(30).fill(0); // 30 seconds history
    this.el = null;
    this.mapAnimationId = null;
    this.activeAttacks = []; // Attacker animation states
    
    this.render();
    this.startTimers();
  }

  render() {
    this.el = document.createElement('div');
    this.el.className = 'page-view fade-in';
    this.el.id = 'page-overview';

    // Grid Container
    this.el.innerHTML = `
      <!-- KPI Metrics Grid -->
      <div class="kpi-grid">
        <div class="card kpi-card">
          <div>
            <div class="detail-label">Logs Ingested</div>
            <div class="value" id="kpi-total-logs">0</div>
          </div>
          <div class="subtitle" id="kpi-db-status">IndexedDB Storage Active</div>
          <svg class="kpi-icon" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4m0 5c0 2.21-3.582 4-8 4s-8-1.79-8-4" /></svg>
        </div>

        <div class="card kpi-card">
          <div>
            <div class="detail-label">Events Per Second (EPS)</div>
            <div class="value" id="kpi-eps">0.0</div>
          </div>
          <div class="subtitle">Real-time Ingestion Stream</div>
          <svg class="kpi-icon" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z" /></svg>
        </div>

        <div class="card kpi-card" id="kpi-alerts-card">
          <div>
            <div class="detail-label">Active Alerts</div>
            <div class="value" id="kpi-active-alerts" style="color: var(--color-critical);">0</div>
          </div>
          <div class="subtitle" id="kpi-alerts-info">Threat Anomaly Threshold: 65%</div>
          <svg class="kpi-icon" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" /></svg>
        </div>

        <div class="card kpi-card">
          <div>
            <div class="detail-label">Mitigation Rate</div>
            <div class="value" id="kpi-mitigation-rate" style="color: var(--accent-cyan);">0.0%</div>
          </div>
          <div class="subtitle" id="kpi-mitigated-count">0 / 0 Threats Mitigated</div>
          <svg class="kpi-icon" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.952 11.952 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg>
        </div>
      </div>

      <!-- Charts Grid -->
      <div class="charts-grid">
        <!-- Live Traffic Activity -->
        <div class="card chart-wide">
          <div class="card-title">
            <span>Ingestion Rate (EPS history)</span>
            <span class="status-indicator"><span class="status-dot pulse"></span> <span style="font-size:0.75rem;">LIVE</span></span>
          </div>
          <div class="chart-container" id="eps-chart-container">
            <svg id="eps-sparkline-svg" width="100%" height="200" style="overflow: visible;"></svg>
          </div>
        </div>

        <!-- Threat Distribution Doughnut -->
        <div class="card chart-narrow">
          <div class="card-title">Threat Breakdown</div>
          <div class="chart-container" style="justify-content: center; align-items: center; height: 200px;">
            <svg id="threat-doughnut-svg" width="160" height="160" style="transform: rotate(-90deg); overflow: visible;"></svg>
            <div id="threat-doughnut-legend" style="position:absolute; right:-20px; font-size:0.75rem; display:flex; flex-direction:column; gap:4px;"></div>
          </div>
        </div>
        
        <!-- High-tech Global Cyber Threat Map -->
        <div class="card chart-full">
          <div class="card-title">
            <span>Threat Origin Tracking Map</span>
            <span style="font-size: 0.75rem; color: var(--text-secondary);" id="active-attacks-counter">0 Active Threat Vectors</span>
          </div>
          <div class="map-container">
            <svg id="threat-map-svg" width="100%" height="250" style="background:#05060b;"></svg>
          </div>
        </div>
      </div>

      <!-- Recent Alerts and Triage Table -->
      <div class="card">
        <div class="card-title">
          <span>Critical Security Anomalies</span>
          <button class="btn" id="btn-view-all-alerts" style="font-size: 0.75rem; padding: 4px 12px;">Go to Alert Center &rarr;</button>
        </div>
        <div class="log-table-container">
          <table class="log-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Source IP</th>
                <th>Target Node</th>
                <th>Threat Classification</th>
                <th>Anomaly Score</th>
                <th>Risk Level</th>
              </tr>
            </thead>
            <tbody id="overview-recent-alerts-body">
              <tr>
                <td colspan="6" style="text-align: center; color: var(--text-muted); padding: 24px;">No critical anomalies logged yet.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    `;

    this.container.appendChild(this.el);

    // Setup map SVG base nodes
    this.initMapSvg();

    // Event listener for view all alerts
    document.getElementById('btn-view-all-alerts').addEventListener('click', () => {
      this.onNavigate('alerts');
    });
  }

  startTimers() {
    // Run update sequence every 1 second
    this.updateInterval = setInterval(() => this.tick(), 1000);
    this.mapAnimInterval = requestAnimationFrame(() => this.animateMap());
  }

  destroy() {
    clearInterval(this.updateInterval);
    cancelAnimationFrame(this.mapAnimInterval);
  }

  async tick() {
    if (!this.el.classList.contains('active')) return;
    
    // Ingest data
    const stats = await this.db.getStats();
    
    // Update KPI UI
    document.getElementById('kpi-total-logs').innerText = stats.totalLogs.toLocaleString();
    document.getElementById('kpi-active-alerts').innerText = stats.totalAlerts.toLocaleString();
    
    // Mitigation rate calculations
    const mitigationRate = stats.totalAlerts > 0 
      ? ((stats.mitigatedAlerts / stats.totalAlerts) * 100).toFixed(1) 
      : '100.0';
    document.getElementById('kpi-mitigation-rate').innerText = `${mitigationRate}%`;
    document.getElementById('kpi-mitigated-count').innerText = `${stats.mitigatedAlerts} / ${stats.totalAlerts} Mitigated`;
    
    // Anomaly color shift for Active Alerts
    const alertsCard = document.getElementById('kpi-alerts-card');
    if (stats.totalAlerts > 0) {
      alertsCard.classList.add('alarm-pulse');
    } else {
      alertsCard.classList.remove('alarm-pulse');
    }

    // Shift EPS sparkline
    // Calculate current EPS (count difference or a moving rate based on new logs)
    // We simulate a rolling window for EPS inside main.js and inject it, or calculate from recent logs
    this.drawEPSSparkline();
    this.drawThreatDoughnut(stats.threatsDistribution);
    this.loadRecentAlerts();
  }

  setEPS(currentEPS) {
    this.epsHistory.push(currentEPS);
    this.epsHistory.shift();
    const epsVal = document.getElementById('kpi-eps');
    if (epsVal) epsVal.innerText = currentEPS.toFixed(1);
  }

  drawEPSSparkline() {
    const svg = document.getElementById('eps-sparkline-svg');
    if (!svg) return;
    
    const width = svg.clientWidth || 600;
    const height = 180;
    
    const maxVal = Math.max(...this.epsHistory, 5); // Minimum scale floor of 5
    const pointsCount = this.epsHistory.length;
    
    // Build path coordinates
    const points = this.epsHistory.map((val, idx) => {
      const x = (idx / (pointsCount - 1)) * width;
      const y = height - (val / maxVal) * (height - 20) - 10;
      return { x, y };
    });

    // Make smooth SVG line
    let d = `M ${points[0].x} ${points[0].y}`;
    for (let i = 0; i < points.length - 1; i++) {
      const xc = (points[i].x + points[i + 1].x) / 2;
      const yc = (points[i].y + points[i + 1].y) / 2;
      d += ` Q ${points[i].x} ${points[i].y}, ${xc} ${yc}`;
    }
    d += ` L ${points[points.length - 1].x} ${points[points.length - 1].y}`;

    // Fill path underneath
    const fillD = `${d} L ${width} ${height} L 0 ${height} Z`;

    svg.innerHTML = `
      <defs>
        <linearGradient id="sparkline-grad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="var(--accent-purple)" stop-opacity="0.3"/>
          <stop offset="100%" stop-color="var(--accent-purple)" stop-opacity="0.0"/>
        </linearGradient>
      </defs>
      <!-- Fill Area -->
      <path d="${fillD}" fill="url(#sparkline-grad)" />
      <!-- Glow Line -->
      <path d="${d}" fill="none" stroke="var(--accent-purple)" stroke-width="2" filter="drop-shadow(0 0 4px var(--accent-purple-glow))" />
      <!-- Data points -->
      ${points.map((p, i) => i === points.length - 1 ? `<circle cx="${p.x}" cy="${p.y}" r="4" fill="var(--accent-cyan)" filter="drop-shadow(0 0 5px var(--accent-cyan-glow))"/>` : '').join('')}
    `;
  }

  drawThreatDoughnut(threats) {
    const svg = document.getElementById('threat-doughnut-svg');
    const legend = document.getElementById('threat-doughnut-legend');
    if (!svg || !legend) return;

    // Filter threats, removing 'Normal' from threat breakdown for better visualization
    const threatTypes = Object.keys(threats).filter(k => k !== 'Normal' && threats[k] > 0);
    const totalThreatCount = threatTypes.reduce((sum, k) => sum + threats[k], 0);

    if (totalThreatCount === 0) {
      svg.innerHTML = `
        <circle cx="80" cy="80" r="50" fill="none" stroke="rgba(255,255,255,0.05)" stroke-width="15" />
        <text x="80" y="85" fill="var(--text-muted)" font-family="Orbitron" font-size="9" text-anchor="middle">SAFE STATE</text>
      `;
      legend.innerHTML = '<span style="color:var(--text-muted);">No threat alerts active</span>';
      return;
    }

    const colors = {
      'SQL Injection': 'var(--color-error)',
      'SSH Brute Force': 'var(--color-warn)',
      'DDoS Attack': 'var(--color-critical)',
      'RCE Command': 'var(--accent-purple)'
    };

    const radius = 50;
    const circ = 2 * Math.PI * radius;
    let accumulatedAngle = 0;
    let svgContent = '';
    let legendContent = '';

    threatTypes.forEach(type => {
      const count = threats[type];
      const pct = count / totalThreatCount;
      const strokeLength = pct * circ;
      const strokeOffset = circ - strokeLength + accumulatedAngle;
      
      const strokeColor = colors[type] || 'var(--text-secondary)';

      svgContent += `
        <circle cx="80" cy="80" r="${radius}" 
          fill="none" 
          stroke="${strokeColor}" 
          stroke-width="16" 
          stroke-dasharray="${circ}" 
          stroke-dashoffset="${strokeOffset}" 
          style="transition: stroke-dashoffset 0.5s ease-in-out;"
          title="${type}: ${count}"
        />
      `;

      legendContent += `
        <div style="display:flex; align-items:center; gap:6px;">
          <span style="display:inline-block; width:8px; height:8px; border-radius:50%; background-color:${strokeColor};"></span>
          <span style="color:var(--text-secondary);">${type}</span>
          <span style="color:var(--text-primary);font-weight:600;margin-left:auto;">${count}</span>
        </div>
      `;

      accumulatedAngle -= strokeLength;
    });

    // Add center text
    svgContent += `
      <text x="80" y="85" fill="var(--text-primary)" font-family="Orbitron" font-weight="700" font-size="12" text-anchor="middle" style="transform: rotate(90deg); transform-origin: 80px 80px;">${totalThreatCount}</text>
      <text x="80" y="98" fill="var(--text-muted)" font-family="Orbitron" font-size="8" text-anchor="middle" style="transform: rotate(90deg); transform-origin: 80px 80px;">THREATS</text>
    `;

    svg.innerHTML = svgContent;
    legend.innerHTML = legendContent;
  }

  initMapSvg() {
    const svg = document.getElementById('threat-map-svg');
    if (!svg) return;

    // SVG sizing
    const width = svg.clientWidth || 800;
    const height = 250;
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

    // Map background nodes: Draw a cyber grid representing a map of networks
    let content = `
      <!-- Network Nodes in Background -->
      <g opacity="0.15">
    `;

    // Draw some horizontal and vertical lines for high-tech wireframe look
    for (let x = 40; x < width; x += 60) {
      content += `<line x1="${x}" y1="0" x2="${x}" y2="${height}" stroke="var(--border-glow)" stroke-width="1"/>`;
    }
    for (let y = 30; y < height; y += 45) {
      content += `<line x1="0" y1="${y}" x2="${width}" y2="${y}" stroke="var(--border-glow)" stroke-width="1"/>`;
    }
    content += '</g>';

    // Targets Node: SIEM Hub in Silicon Valley (approx center-left coords in canvas space)
    const targetX = width * 0.35;
    const targetY = height * 0.55;
    this.targetCoords = { x: targetX, y: targetY };

    content += `
      <!-- Silicon Valley Host node (SIEM Target) -->
      <g id="siem-hub-node">
        <circle cx="${targetX}" cy="${targetY}" r="15" fill="rgba(0, 245, 212, 0.05)" stroke="var(--accent-cyan)" stroke-width="1" stroke-dasharray="3 3"/>
        <circle cx="${targetX}" cy="${targetY}" r="6" fill="var(--accent-cyan)" filter="drop-shadow(0 0 8px var(--accent-cyan-glow))" />
        <circle cx="${targetX}" cy="${targetY}" r="2" fill="#fff" />
        <text x="${targetX}" y="${targetY - 14}" fill="var(--accent-cyan)" font-family="Orbitron" font-size="8" text-anchor="middle" font-weight="600">SIEM CORE HUB</text>
      </g>
    `;

    svg.innerHTML = content;
  }

  /** Triggers a visual attack line on the map */
  triggerAttackAnimation(sourceCountry, ip, threatType) {
    const svg = document.getElementById('threat-map-svg');
    if (!svg || !this.targetCoords) return;

    // Standard threat colors
    const colors = {
      'SQL Injection': 'var(--color-error)',
      'SSH Brute Force': 'var(--color-warn)',
      'DDoS Attack': 'var(--color-critical)',
      'RCE Command': 'var(--accent-purple)'
    };
    
    const color = colors[threatType] || 'var(--text-secondary)';

    // Randomize attack origin coord in map
    // Keep it away from our target
    const width = svg.clientWidth || 800;
    const height = 250;
    let srcX = Math.random() * width;
    let srcY = Math.random() * height;
    
    // Ensure distance
    while (Math.hypot(srcX - this.targetCoords.x, srcY - this.targetCoords.y) < 150) {
      srcX = Math.random() * width;
      srcY = Math.random() * height;
    }

    // Add attack node details to list
    const attackId = 'attack-' + Math.random().toString(36).substring(2, 9);
    
    // Attack state
    const attack = {
      id: attackId,
      srcX,
      srcY,
      tgtX: this.targetCoords.x,
      tgtY: this.targetCoords.y,
      progress: 0,
      color,
      ip,
      country: sourceCountry,
      threatType
    };

    this.activeAttacks.push(attack);
    this.updateActiveAttacksCounter();

    // Render static attacker dot
    const attackerG = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    attackerG.setAttribute('id', `node-${attackId}`);
    attackerG.innerHTML = `
      <circle cx="${srcX}" cy="${srcY}" r="4" fill="${color}" filter="drop-shadow(0 0 6px ${color})" />
      <text x="${srcX}" y="${srcY - 8}" fill="var(--text-secondary)" font-family="JetBrains Mono" font-size="7" text-anchor="middle">${sourceCountry} (${ip})</text>
    `;
    svg.appendChild(attackerG);

    // After 4 seconds, clean up animation node
    setTimeout(() => {
      this.activeAttacks = this.activeAttacks.filter(a => a.id !== attackId);
      this.updateActiveAttacksCounter();
      const node = document.getElementById(`node-${attackId}`);
      const line = document.getElementById(`line-${attackId}`);
      if (node) node.remove();
      if (line) line.remove();
    }, 4000);
  }

  updateActiveAttacksCounter() {
    const counter = document.getElementById('active-attacks-counter');
    if (counter) {
      counter.innerText = `${this.activeAttacks.length} Active Threat Vectors`;
    }
  }

  animateMap() {
    if (!this.el.classList.contains('active')) {
      this.mapAnimationId = requestAnimationFrame(() => this.animateMap());
      return;
    }

    const svg = document.getElementById('threat-map-svg');
    if (svg) {
      this.activeAttacks.forEach(attack => {
        // Draw/update cubic curve for threat route
        let path = svg.querySelector(`#line-${attack.id}`);
        if (!path) {
          path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
          path.setAttribute('id', `line-${attack.id}`);
          path.setAttribute('fill', 'none');
          path.setAttribute('stroke', attack.color);
          path.setAttribute('stroke-width', '1.5');
          path.setAttribute('stroke-linecap', 'round');
          // Add a dasharray for cyber line flow
          path.setAttribute('stroke-dasharray', '8 40');
          svg.appendChild(path);
        }

        // Animate dash offset for bullet pulse
        attack.progress += 0.8; // speed
        path.setAttribute('stroke-dashoffset', -attack.progress);

        // Control curve shape
        const midX = (attack.srcX + attack.tgtX) / 2;
        const midY = (attack.srcY + attack.tgtY) / 2 - 40; // Curve arc height
        
        path.setAttribute('d', `M ${attack.srcX} ${attack.srcY} Q ${midX} ${midY} ${attack.tgtX} ${attack.tgtY}`);
      });
    }

    this.mapAnimationId = requestAnimationFrame(() => this.animateMap());
  }

  async loadRecentAlerts() {
    const listBody = document.getElementById('overview-recent-alerts-body');
    if (!listBody) return;

    // Fetch last 5 alerts from database
    const alerts = await this.db.getLogs({
      onlyAlerts: true,
      limit: 5
    });

    if (alerts.length === 0) {
      listBody.innerHTML = `
        <tr>
          <td colspan="6" style="text-align: center; color: var(--text-muted); padding: 24px;">No critical alerts logged. Core operational network safe.</td>
        </tr>
      `;
      return;
    }

    listBody.innerHTML = alerts.map(alert => {
      const date = new Date(alert.timestamp).toLocaleTimeString();
      let badgeClass = 'badge-warn';
      if (alert.level === 'CRITICAL') badgeClass = 'badge-critical';
      else if (alert.level === 'ERROR') badgeClass = 'badge-error';

      const statusText = alert.mitigated === 1 
        ? `<span style="color:var(--color-normal); font-weight:600;">Mitigated</span>`
        : `<span style="color:var(--color-critical); font-weight:600; animation:blink-anim 2s infinite;">Active Alert</span>`;

      return `
        <tr class="log-row alert-threat" onclick="document.dispatchEvent(new CustomEvent('inspect-log', {detail: '${alert.id}'}))">
          <td><span class="terminal-text" style="color:var(--text-secondary);">${date}</span></td>
          <td><span class="terminal-text">${alert.sourceIP} (${alert.geolocation.country})</span></td>
          <td><span class="terminal-text" style="color:var(--accent-cyan);">${alert.service}</span></td>
          <td><span class="badge ${badgeClass}">${alert.threatType}</span></td>
          <td>
            <div class="anomaly-bar-wrapper" title="Anomaly Score: ${(alert.anomalyScore * 100).toFixed(0)}%">
              <div class="anomaly-bar" style="width:${alert.anomalyScore * 100}%; background-color:${alert.level === 'CRITICAL' ? 'var(--color-critical)' : 'var(--color-error)'};"></div>
            </div>
          </td>
          <td>${statusText}</td>
        </tr>
      `;
    }).join('');
  }
}

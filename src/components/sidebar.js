/**
 * Mini SIEM Sidebar Component
 * Manages the navigation bar, tab switching, and system statuses.
 */

export class Sidebar {
  constructor(container, options = {}) {
    this.container = container;
    this.activeTab = options.activeTab || 'overview';
    this.onTabChange = options.onTabChange || (() => {});
    
    this.menuItems = [
      { id: 'overview', label: 'Overview', icon: 'grid-icon' },
      { id: 'logs', label: 'Log Explorer', icon: 'terminal-icon' },
      { id: 'ml', label: 'ML Manager', icon: 'brain-icon' },
      { id: 'alerts', label: 'Alert Center', icon: 'shield-alert-icon' },
      { id: 'rules', label: 'Rules Engine', icon: 'git-branch-icon' },
      { id: 'sensors', label: 'Sensor Agent', icon: 'cpu-icon' }
    ];

    this.render();
  }

  render() {
    this.sidebarEl = document.createElement('aside');
    this.sidebarEl.className = 'sidebar';
    
    // Logo
    const logoEl = document.createElement('div');
    logoEl.className = 'sidebar-logo';
    logoEl.innerHTML = `<h1><span>MINI</span> SIEM</h1>`;
    this.sidebarEl.appendChild(logoEl);

    // Menu
    this.menuList = document.createElement('ul');
    this.menuList.className = 'sidebar-menu';
    
    this.menuItems.forEach(item => {
      const li = document.createElement('li');
      
      const a = document.createElement('a');
      a.className = `sidebar-item ${this.activeTab === item.id ? 'active' : ''}`;
      a.dataset.tab = item.id;
      
      // Select appropriate SVG based on key
      const svgIcon = this.getIconSvg(item.icon);
      a.innerHTML = `${svgIcon} <span>${item.label}</span>`;
      
      a.addEventListener('click', (e) => {
        e.preventDefault();
        this.setActiveTab(item.id);
      });
      
      li.appendChild(a);
      this.menuList.appendChild(li);
    });
    this.sidebarEl.appendChild(this.menuList);

    // Footer with Status
    const footerEl = document.createElement('div');
    footerEl.className = 'sidebar-footer';
    footerEl.innerHTML = `
      <div class="status-indicator">
        <span class="status-dot pulse"></span>
        <span>SIEM Collector Active</span>
      </div>
      <div class="status-indicator" style="margin-top: 8px; font-size: 0.75rem; color: var(--text-muted);">
        <span>System: Vercel Serverless</span>
      </div>
      <div class="status-indicator" style="font-size: 0.75rem; color: var(--text-muted);">
        <span id="sidebar-stats-logs">Logs: 0</span>
      </div>
      <div class="status-indicator" style="font-size: 0.75rem; color: var(--text-muted);">
        <span id="sidebar-stats-alerts">Alerts: 0</span>
      </div>
    `;
    this.sidebarEl.appendChild(footerEl);

    this.container.appendChild(this.sidebarEl);
  }

  setActiveTab(tabId) {
    if (this.activeTab === tabId) return;
    this.activeTab = tabId;
    
    const items = this.menuList.querySelectorAll('.sidebar-item');
    items.forEach(item => {
      if (item.dataset.tab === tabId) {
        item.classList.add('active');
      } else {
        item.classList.remove('active');
      }
    });

    this.onTabChange(tabId);
  }

  updateStats(totalLogs, totalAlerts) {
    const logStats = document.getElementById('sidebar-stats-logs');
    const alertStats = document.getElementById('sidebar-stats-alerts');
    if (logStats) logStats.innerText = `Logs Ingested: ${totalLogs.toLocaleString()}`;
    if (alertStats) alertStats.innerText = `Threat Alerts: ${totalAlerts.toLocaleString()}`;
  }

  getIconSvg(name) {
    // Return SVG strings for lucide icons
    const icons = {
      'grid-icon': `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>`,
      'terminal-icon': `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
      'brain-icon': `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z"/><path d="M12 6v12"/><path d="M8 10c0-1.5 1-2.5 2-2.5h4c1 0 2 1 2 2.5s-1 2.5-2 2.5H10c-1 0-2-1-2-2.5z"/></svg>`,
      'shield-alert-icon': `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`,
      'git-branch-icon': `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="3" x2="6" y2="15"/><circle cx="18" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M18 9a9 9 0 0 1-9 9"/></svg>`,
      'cpu-icon': `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="15" x2="23" y2="15"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="15" x2="4" y2="15"/></svg>`
    };
    return icons[name] || '';
  }
}

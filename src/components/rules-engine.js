/**
 * Mini SIEM Rules Engine Component
 * Manages core and custom regex-based correlation rules.
 */

export class RulesEnginePanel {
  constructor(container, options = {}) {
    this.container = container;
    
    // Default rules state stored in localStorage or memory
    this.rules = JSON.parse(localStorage.getItem('siem_rules')) || [
      {
        id: 'rule_brute_force',
        name: 'SSH Brute Force Correlation',
        description: 'Flag source IP if failed logins >= 3 inside a 60-second window.',
        enabled: true,
        type: 'core'
      },
      {
        id: 'rule_ddos',
        name: 'DDoS Rate Anomaly Scorer',
        description: 'Trigger Critical Threat alert if traffic frequency from same IP exceeds 8 requests in 10 seconds.',
        enabled: true,
        type: 'core'
      },
      {
        id: 'rule_sqli',
        name: 'SQL Injection Signature Detection',
        description: 'Raise ERROR alert if query patterns (UNION SELECT, OR 1=1) target database service.',
        enabled: true,
        type: 'core'
      },
      {
        id: 'rule_rce',
        name: 'Remote Code Shell Check',
        description: 'Flag CRITICAL RCE if log command payloads (wget, curl, chmod) touch system kernel logs.',
        enabled: true,
        type: 'core'
      }
    ];

    this.render();
  }

  render() {
    this.el = document.createElement('div');
    this.el.className = 'page-view fade-in';
    this.el.id = 'page-rules';

    this.el.innerHTML = `
      <div class="charts-grid">
        <!-- Rules List -->
        <div class="card chart-wide">
          <div class="card-title">Active Security Correlation Rules</div>
          <div id="rules-list-container" style="display:flex; flex-direction:column;">
            <!-- Programmatic rules rows -->
          </div>
        </div>

        <!-- Add Custom Rule Form -->
        <div class="card chart-narrow">
          <div class="card-title">Add Custom Pattern Rule</div>
          <form id="form-custom-rule" style="display:flex; flex-direction:column; gap:12px;">
            <div>
              <label class="detail-label" style="display:block; margin-bottom:6px;">Rule Identifier</label>
              <input type="text" id="rule-id" class="search-input" style="padding:8px 12px;" placeholder="custom_sqli_check" required />
            </div>
            <div>
              <label class="detail-label" style="display:block; margin-bottom:6px;">Rule Name</label>
              <input type="text" id="rule-name" class="search-input" style="padding:8px 12px;" placeholder="Detect Custom Exploit" required />
            </div>
            <div>
              <label class="detail-label" style="display:block; margin-bottom:6px;">Description</label>
              <input type="text" id="rule-desc" class="search-input" style="padding:8px 12px;" placeholder="Detects specific payloads..." required />
            </div>
            <div>
              <label class="detail-label" style="display:block; margin-bottom:6px;">Regex Pattern</label>
              <input type="text" id="rule-regex" class="search-input" style="padding:8px 12px; font-family:'JetBrains Mono';" placeholder="(?i)(exploit_string|payload)" required />
            </div>
            <div>
              <label class="detail-label" style="display:block; margin-bottom:6px;">Target Level</label>
              <select id="rule-level" class="select-input" style="width:100%; padding:8px 12px;">
                <option value="WARN">WARN</option>
                <option value="ERROR">ERROR</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            </div>
            <button type="submit" class="btn btn-primary" style="justify-content:center; margin-top:10px;">Create Active Rule</button>
          </form>
        </div>
      </div>
    `;

    this.container.appendChild(this.el);
    
    this.drawRulesList();
    this.initEventListeners();
  }

  initEventListeners() {
    const form = document.getElementById('form-custom-rule');

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      
      const id = document.getElementById('rule-id').value.trim();
      const name = document.getElementById('rule-name').value.trim();
      const desc = document.getElementById('rule-desc').value.trim();
      const regexStr = document.getElementById('rule-regex').value.trim();
      const level = document.getElementById('rule-level').value;

      // Basic regex validation
      try {
        new RegExp(regexStr);
      } catch (err) {
        alert(`Invalid Regular Expression pattern: ${err.message}`);
        return;
      }

      // Add to rules array
      const newRule = {
        id,
        name,
        description: desc,
        regex: regexStr,
        level,
        enabled: true,
        type: 'custom'
      };

      this.rules.push(newRule);
      this.saveRules();
      this.drawRulesList();
      
      form.reset();
      alert('Custom rule successfully compiled and loaded into active correlation engines.');
    });
  }

  drawRulesList() {
    const list = document.getElementById('rules-list-container');
    if (!list) return;

    if (this.rules.length === 0) {
      list.innerHTML = '<span style="color:var(--text-muted); text-align:center; padding:20px;">No correlation rules configured.</span>';
      return;
    }

    list.innerHTML = this.rules.map(rule => {
      const isChecked = rule.enabled ? 'checked' : '';
      const badgeStyle = rule.type === 'core' 
        ? 'background:rgba(157, 78, 221, 0.1); color:var(--accent-purple); border:1px solid rgba(157, 78, 221, 0.2);'
        : 'background:rgba(0, 245, 212, 0.1); color:var(--accent-cyan); border:1px solid rgba(0, 245, 212, 0.2);';
        
      const badgeText = rule.type.toUpperCase();

      return `
        <div class="rule-item" id="row-${rule.id}">
          <div class="rule-info">
            <div style="display:flex; align-items:center; gap:8px;">
              <span class="rule-name">${rule.name}</span>
              <span class="badge" style="font-size:0.6rem; padding:1px 5px; ${badgeStyle}">${badgeText}</span>
              ${rule.level ? `<span class="badge badge-critical" style="font-size:0.6rem; padding:1px 5px; background:rgba(255,0,84,0.08); border-color:var(--color-critical); color:var(--color-critical);">${rule.level}</span>` : ''}
            </div>
            <span class="rule-desc">${rule.description}</span>
            ${rule.regex ? `<span class="terminal-text" style="font-size:0.7rem; color:var(--accent-cyan); display:block; margin-top:2px;">Pattern: ${rule.regex}</span>` : ''}
          </div>
          
          <div style="display:flex; align-items:center; gap:16px;">
            <!-- Toggle -->
            <label class="switch">
              <input type="checkbox" class="rule-toggle-input" data-id="${rule.id}" ${isChecked}>
              <span class="slider"></span>
            </label>
            
            <!-- Delete Button for custom rules -->
            ${rule.type === 'custom' ? `
              <button class="btn btn-delete-rule" data-id="${rule.id}" style="padding:4px 8px; font-size:0.7rem; color:var(--color-critical); border-color:rgba(255,0,84,0.2);">
                Delete
              </button>
            ` : ''}
          </div>
        </div>
      `;
    }).join('');

    // Bind event listeners for toggles and delete buttons
    const toggles = list.querySelectorAll('.rule-toggle-input');
    toggles.forEach(toggle => {
      toggle.addEventListener('change', (e) => {
        const id = e.target.dataset.id;
        const rule = this.rules.find(r => r.id === id);
        if (rule) {
          rule.enabled = e.target.checked;
          this.saveRules();
          
          // Notify ingestion engine
          document.dispatchEvent(new CustomEvent('rules-updated'));
        }
      });
    });

    const deleteBtns = list.querySelectorAll('.btn-delete-rule');
    deleteBtns.forEach(btn => {
      btn.addEventListener('click', (e) => {
        const id = e.target.dataset.id;
        if (confirm('Delete this custom correlation rule?')) {
          this.rules = this.rules.filter(r => r.id !== id);
          this.saveRules();
          this.drawRulesList();
          
          // Notify ingestion engine
          document.dispatchEvent(new CustomEvent('rules-updated'));
        }
      });
    });
  }

  saveRules() {
    localStorage.setItem('siem_rules', JSON.stringify(this.rules));
  }

  /** Evaluates custom regular expression rules against incoming log */
  evaluateRules(log) {
    const msg = (log.message || '').toLowerCase();
    const service = (log.service || '').toLowerCase();
    const triggered = [];

    // Filter enabled rules
    const activeRules = this.rules.filter(r => r.enabled);

    for (const rule of activeRules) {
      if (rule.type === 'custom' && rule.regex) {
        try {
          const reg = new RegExp(rule.regex, 'i');
          if (reg.test(log.message)) {
            triggered.push({
              name: rule.name,
              level: rule.level || 'WARN'
            });
          }
        } catch (e) {
          console.error(`Invalid custom regex in rule evaluation: ${rule.id}`);
        }
      }
    }

    return triggered;
  }
}

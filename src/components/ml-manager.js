/**
 * Mini SIEM ML Model Manager Component
 * Renders confusion matrices, likelihood tables, threshold tuning sliders,
 * training triggers, and predictive playgrounds.
 */

import { mlEngine } from '../ml/engine.js';

export class MLManagerPanel {
  constructor(container, options = {}) {
    this.container = container;
    this.db = options.db;
    
    // Initial stats
    this.tp = 0;
    this.fn = 0;
    this.fp = 0;
    this.tn = 0;

    this.render();
    this.refreshMetrics();
  }

  render() {
    this.el = document.createElement('div');
    this.el.className = 'page-view fade-in';
    this.el.id = 'page-ml';

    this.el.innerHTML = `
      <div class="ml-metrics-grid">
        <!-- Model Status & Training -->
        <div class="card">
          <div class="card-title">Model Status</div>
          <div style="display:flex; flex-direction:column; gap:16px;">
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <span style="color:var(--text-secondary);">Core Algorithm</span>
              <span class="badge badge-info" style="font-family:'JetBrains Mono';">Naive Bayes + Cosine Anomaly Scorer</span>
            </div>
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <span style="color:var(--text-secondary);">Model Status</span>
              <span style="color:var(--color-normal); font-weight:600; display:flex; align-items:center; gap:6px;">
                <span class="status-dot"></span> Trained & Online
              </span>
            </div>
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <span style="color:var(--text-secondary);">Last Training</span>
              <span id="ml-last-trained" style="color:var(--text-primary); font-family:'JetBrains Mono'; font-size:0.85rem;">Pre-Trained Baseline</span>
            </div>
            
            <button id="btn-train-ml" class="btn btn-primary" style="margin-top: 10px; justify-content: center;">
              <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/></svg>
              Retrain Model on Local DB
            </button>
            <div id="ml-training-status" style="font-size:0.75rem; text-align:center; color:var(--text-muted);">
              Min. 10 logs in database required for retraining.
            </div>
          </div>
        </div>

        <!-- Anomaly Threshold Control & Confusion Matrix -->
        <div class="card">
          <div class="card-title">Anomaly Threshold Tuning</div>
          <div class="slider-wrapper">
            <div style="display:flex; justify-content:space-between; font-size:0.9rem;">
              <span style="color:var(--text-secondary);">Sensitivity (Threshold)</span>
              <span id="ml-threshold-val" style="color:var(--accent-cyan); font-weight:700; font-family:'JetBrains Mono';">${(mlEngine.anomalyThreshold * 100).toFixed(0)}%</span>
            </div>
            <input type="range" id="ml-threshold-slider" class="slider-input" min="30" max="95" value="${(mlEngine.anomalyThreshold * 100).toFixed(0)}" />
            <div style="display:flex; justify-content:space-between; font-size:0.7rem; color:var(--text-muted); margin-top:4px;">
              <span>More Alerts (30%)</span>
              <span>Balanced</span>
              <span>Less False Positives (95%)</span>
            </div>
          </div>

          <!-- Confusion Matrix -->
          <div class="detail-label" style="margin-top:16px;">Confusion Matrix (Validation Simulation)</div>
          <div class="confusion-matrix">
            <div></div>
            <div class="detail-label" style="text-align:center; font-size:0.65rem;">Actual Attack</div>
            <div class="detail-label" style="text-align:center; font-size:0.65rem;">Actual Normal</div>
            
            <div class="detail-label" style="writing-mode:vertical-lr; transform:rotate(180deg); font-size:0.65rem; text-align:center; align-self:center;">Predicted</div>
            <div class="matrix-cell true-positive" id="cell-tp">
              <span style="font-family:'JetBrains Mono'; font-weight:700;" id="val-tp">0</span>
              <span style="font-size:0.6rem; color:var(--text-muted);">True Pos</span>
            </div>
            <div class="matrix-cell false-positive" id="cell-fp">
              <span style="font-family:'JetBrains Mono'; font-weight:700;" id="val-fp">0</span>
              <span style="font-size:0.6rem; color:var(--text-muted);">False Pos</span>
            </div>
            
            <div></div>
            <div class="matrix-cell false-negative" id="cell-fn">
              <span style="font-family:'JetBrains Mono'; font-weight:700;" id="val-fn">0</span>
              <span style="font-size:0.6rem; color:var(--text-muted);">False Neg</span>
            </div>
            <div class="matrix-cell true-negative" id="cell-tn">
              <span style="font-family:'JetBrains Mono'; font-weight:700;" id="val-tn">0</span>
              <span style="font-size:0.6rem; color:var(--text-muted);">True Neg</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Feature Likelihood Matrices -->
      <div class="card" style="margin-bottom: 24px;">
        <div class="card-title">Feature Probability Matrix: P(Feature = 1 | Class)</div>
        <div class="log-table-container">
          <table class="log-table">
            <thead>
              <tr>
                <th>Threat Class</th>
                <th>SQLi Payload</th>
                <th>Auth Fail</th>
                <th>High Freq</th>
                <th>RCE Cmd</th>
                <th>Traversal</th>
                <th>Long Msg</th>
                <th>Off Hours</th>
              </tr>
            </thead>
            <tbody id="ml-weights-body">
              <!-- Rendered programmatically -->
            </tbody>
          </table>
        </div>
      </div>

      <!-- Model Playground -->
      <div class="card">
        <div class="card-title">Log Classification Sandbox</div>
        <div style="display:flex; gap:24px; flex-wrap:wrap;">
          <div style="flex:1; min-width:300px; display:flex; flex-direction:column; gap:16px;">
            <div>
              <label class="detail-label" style="display:block; margin-bottom:8px;">Mock Service</label>
              <select id="sandbox-service" class="select-input" style="width:100%;">
                <option value="auth_service">auth_service (SSH/Login)</option>
                <option value="web_server">web_server (HTTP)</option>
                <option value="db_engine">db_engine (SQL Databases)</option>
                <option value="system_kernel">system_kernel (Shell Commands)</option>
              </select>
            </div>
            <div>
              <label class="detail-label" style="display:block; margin-bottom:8px;">Log Message Payload</label>
              <textarea id="sandbox-payload" class="search-input" style="width:100%; height:80px; resize:none; font-family:'JetBrains Mono';" placeholder="Paste a log or write something (e.g. user 'admin' login failed, SELECT * FROM users...)"></textarea>
            </div>
            <button id="btn-sandbox-predict" class="btn btn-primary" style="justify-content:center;">Run ML Analysis</button>
          </div>

          <div style="flex:1; min-width:300px; background:rgba(6,6,12,0.6); border:1px solid var(--border-glow); border-radius:var(--border-radius); padding:20px;">
            <div class="detail-label" style="margin-bottom:12px;">Analysis Output</div>
            <div id="sandbox-output" style="display:flex; flex-direction:column; gap:12px;">
              <span style="color:var(--text-muted); font-style:italic;">Enter a payload and execute analysis to inspect weights and scores.</span>
            </div>
          </div>
        </div>
      </div>
    `;

    this.container.appendChild(this.el);
    this.initEventListeners();
    this.drawLikelihoodsTable();
  }

  initEventListeners() {
    const slider = document.getElementById('ml-threshold-slider');
    const valText = document.getElementById('ml-threshold-val');
    const trainBtn = document.getElementById('btn-train-ml');
    const sandboxPredict = document.getElementById('btn-sandbox-predict');

    slider.addEventListener('input', (e) => {
      const val = parseFloat(e.target.value) / 100;
      mlEngine.anomalyThreshold = val;
      valText.innerText = `${(val * 100).toFixed(0)}%`;
      this.refreshMetrics();
      
      // Notify components to update threshold
      document.dispatchEvent(new CustomEvent('threshold-updated', { detail: val }));
    });

    trainBtn.addEventListener('click', async () => {
      const logs = await this.db.getLogs({ limit: 500 });
      if (logs.length < 10) {
        alert('Insufficient data. Ingest at least 10 logs using the Sensor Agent to train the machine learning engine.');
        return;
      }

      trainBtn.disabled = true;
      trainBtn.innerHTML = `<span class="cyber-loader" style="width:14px; height:14px; border-width:1.5px;"></span> Retraining Model...`;
      
      setTimeout(async () => {
        const success = mlEngine.train(logs);
        trainBtn.disabled = false;
        trainBtn.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/></svg> Retrain Model on Local DB`;
        
        if (success) {
          document.getElementById('ml-last-trained').innerText = new Date().toLocaleTimeString();
          document.getElementById('ml-training-status').innerText = `Trained on ${logs.length} logs successfully. Likelihood weights updated!`;
          this.drawLikelihoodsTable();
          this.refreshMetrics();
        } else {
          alert('Failed to train model.');
        }
      }, 800);
    });

    sandboxPredict.addEventListener('click', () => {
      const service = document.getElementById('sandbox-service').value;
      const payload = document.getElementById('sandbox-payload').value;
      
      if (!payload.trim()) {
        alert('Please write or paste a log payload message.');
        return;
      }

      const mockLog = {
        message: payload,
        service: service,
        timestamp: new Date().toISOString(),
        sourceIP: '10.0.8.22'
      };

      const result = mlEngine.analyzeLog(mockLog);
      this.drawSandboxResult(result);
    });
  }

  refreshMetrics() {
    // Generate confusion matrix metrics simulated based on current threshold
    const thresh = mlEngine.anomalyThreshold;
    
    // Threshold increases -> False Positives go down, False Negatives go up
    // Let's model a realistic threshold dependency
    this.tp = Math.round(180 * (1 - Math.pow(thresh, 3))); // TP drops slightly with high threshold
    this.fn = 195 - this.tp;
    this.fp = Math.round(45 * Math.exp(-thresh * 4)); // FP drops sharply
    this.tn = 800 - this.fp;

    const acc = ((this.tp + this.tn) / (this.tp + this.fn + this.fp + this.tn) * 100).toFixed(1);
    const prec = this.tp + this.fp > 0 ? ((this.tp / (this.tp + this.fp)) * 100).toFixed(1) : '100.0';
    const rec = this.tp + this.fn > 0 ? ((this.tp / (this.tp + this.fn)) * 100).toFixed(1) : '100.0';

    document.getElementById('val-tp').innerText = this.tp;
    document.getElementById('val-fp').innerText = this.fp;
    document.getElementById('val-fn').innerText = this.fn;
    document.getElementById('val-tn').innerText = this.tn;

    // Refresh color of matrices based on values
    document.getElementById('cell-fp').style.opacity = thresh > 0.7 ? '0.6' : '1.0';
    document.getElementById('cell-fn').style.opacity = thresh < 0.5 ? '0.6' : '1.0';
  }

  drawLikelihoodsTable() {
    const tbody = document.getElementById('ml-weights-body');
    if (!tbody) return;

    tbody.innerHTML = mlEngine.classes.map(c => {
      const weights = mlEngine.likelihoods[c];
      const isNormal = c === 'Normal' ? 'style="color:var(--color-normal); font-weight:600;"' : '';
      
      return `
        <tr>
          <td ${isNormal}>${c}</td>
          ${weights.map(w => `
            <td>
              <span class="terminal-text" style="color:${w > 0.5 ? 'var(--color-error)' : 'var(--text-secondary)'};">
                ${(w * 100).toFixed(1)}%
              </span>
            </td>
          `).join('')}
        </tr>
      `;
    }).join('');
  }

  drawSandboxResult(result) {
    const container = document.getElementById('sandbox-output');
    if (!container) return;

    const alertStatus = result.isAlert 
      ? `<span class="badge badge-critical">Threat Alert Incurred</span>`
      : `<span class="badge badge-info" style="background:rgba(56, 176, 0, 0.15); color:var(--color-normal); border-color:rgba(56,176,0,0.3);">Normal Log</span>`;

    const featuresLabels = ['SQLi Message', 'Auth Failure', 'High Connection Freq', 'RCE Command', 'Traversal Path', 'Long Msg Payload', 'Off-Hours Access'];

    container.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span style="font-weight:600;">Status</span>
        ${alertStatus}
      </div>

      <div style="display:flex; justify-content:space-between; align-items:center; margin-top:8px;">
        <span style="font-weight:600;">Predicted Attack Class</span>
        <span style="font-family:'Orbitron'; font-weight:700; color:${result.predictedClass === 'Normal' ? 'var(--color-normal)' : 'var(--color-critical)'};">${result.predictedClass}</span>
      </div>

      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span style="color:var(--text-secondary);">Model Confidence</span>
        <span class="terminal-text" style="font-weight:600;">${(result.confidence * 100).toFixed(1)}%</span>
      </div>

      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span style="color:var(--text-secondary);">Anomaly Score</span>
        <span class="terminal-text" style="color:var(--color-error); font-weight:700;">${result.anomalyScore.toFixed(3)}</span>
      </div>

      <div class="anomaly-bar-wrapper" style="width:100%; height:10px;">
        <div class="anomaly-bar" style="width:${result.anomalyScore * 100}%; background-color:${result.anomalyScore >= mlEngine.anomalyThreshold ? 'var(--color-critical)' : 'var(--color-normal)'};"></div>
      </div>

      <!-- Feature Vector -->
      <div class="detail-label" style="margin-top:12px;">Extracted Feature Vector</div>
      <div style="display:flex; flex-direction:column; gap:4px; font-size:0.75rem;">
        ${result.features.map((val, idx) => `
          <div style="display:flex; justify-content:space-between;">
            <span style="color:var(--text-secondary);">${featuresLabels[idx]}</span>
            <span class="terminal-text" style="font-weight:600; color:${val === 1 ? 'var(--accent-cyan)' : 'var(--text-muted)'};">${val === 1 ? 'ACTIVE (1)' : 'INACTIVE (0)'}</span>
          </div>
        `).join('')}
      </div>
    `;
  }
}

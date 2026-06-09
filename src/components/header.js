/**
 * Header Component
 * Top navigation bar with app logo, connection status, key fingerprint, and crypto log toggle.
 */

export class Header {
  /**
   * @param {HTMLElement} container - Parent element to render into
   * @param {object} options
   * @param {Function} options.onToggleLog - Callback when log toggle button is clicked
   */
  constructor(container, { onToggleLog }) {
    this.container = container;
    this.onToggleLog = onToggleLog;
    this.element = null;
    this.statusDot = null;
    this.statusText = null;
    this.fingerprintEl = null;
    this.logActive = false;
    this._render();
  }

  _render() {
    this.element = document.createElement('header');
    this.element.className = 'header';
    this.element.innerHTML = `
      <div class="header__logo">
        <div class="header__icon">
          <svg width="32" height="32" viewBox="0 0 32 32" fill="none">
            <rect x="2" y="2" width="28" height="28" rx="6" stroke="url(#header-grad)" stroke-width="1.5" fill="rgba(0,240,255,0.05)"/>
            <path d="M16 8a5 5 0 0 0-5 5v3h-1a1 1 0 0 0-1 1v7a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-7a1 1 0 0 0-1-1h-1v-3a5 5 0 0 0-5-5zm-3 8v-3a3 3 0 1 1 6 0v3h-6z" fill="url(#header-grad)"/>
            <circle cx="16" cy="21" r="1.5" fill="#06060e"/>
            <defs>
              <linearGradient id="header-grad" x1="0" y1="0" x2="32" y2="32">
                <stop offset="0%" stop-color="#00f0ff"/>
                <stop offset="100%" stop-color="#b400ff"/>
              </linearGradient>
            </defs>
          </svg>
        </div>
        <h1 class="header__title">CryptoChat</h1>
      </div>

      <div class="header__status">
        <span class="status-dot" id="status-dot"></span>
        <span class="status-text" id="status-text">Waiting for peer...</span>
      </div>

      <div class="header__actions">
        <span class="header__fingerprint" id="header-fingerprint" title="Your key fingerprint">—</span>
        <button class="btn-icon" id="btn-toggle-log" title="Toggle Encryption Log" aria-label="Toggle encryption log panel">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
            <polyline points="14 2 14 8 20 8"/>
            <line x1="16" y1="13" x2="8" y2="13"/>
            <line x1="16" y1="17" x2="8" y2="17"/>
            <polyline points="10 9 9 9 8 9"/>
          </svg>
        </button>
      </div>
    `;

    this.statusDot = this.element.querySelector('#status-dot');
    this.statusText = this.element.querySelector('#status-text');
    this.fingerprintEl = this.element.querySelector('#header-fingerprint');

    const toggleBtn = this.element.querySelector('#btn-toggle-log');
    toggleBtn.addEventListener('click', () => {
      this.logActive = !this.logActive;
      toggleBtn.classList.toggle('active', this.logActive);
      this.onToggleLog(this.logActive);
    });

    this.container.appendChild(this.element);
  }

  /**
   * Update connection status display
   * @param {boolean} connected
   * @param {string} [peerFingerprint] - The peer's key fingerprint
   */
  setConnected(connected, peerFingerprint = '') {
    this.statusDot.classList.toggle('connected', connected);
    if (connected) {
      this.statusText.textContent = `Secured with ${peerFingerprint || 'peer'}`;
      this.statusText.style.color = 'var(--green)';
    } else {
      this.statusText.textContent = 'Waiting for peer...';
      this.statusText.style.color = '';
    }
  }

  /**
   * Update the displayed key fingerprint
   * @param {string} fingerprint
   */
  setFingerprint(fingerprint) {
    this.fingerprintEl.textContent = fingerprint;
    this.fingerprintEl.title = `Your key fingerprint: ${fingerprint}`;
  }
}

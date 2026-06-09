/**
 * Crypto Log Panel Component
 * Real-time sidebar showing all encryption/decryption operations
 * with color-coded entries and detailed crypto data.
 */

export class CryptoLog {
  /**
   * @param {HTMLElement} container - Parent element to render into
   * @param {object} options
   * @param {Function} options.onClose - Callback when close button is clicked
   */
  constructor(container, { onClose }) {
    this.container = container;
    this.onClose = onClose;
    this.element = null;
    this.entriesEl = null;
    this.visible = false;
    this._render();
  }

  _render() {
    this.element = document.createElement('aside');
    this.element.className = 'crypto-log hidden';
    this.element.id = 'crypto-log';
    this.element.innerHTML = `
      <div class="crypto-log__header">
        <span class="crypto-log__title">📊 Encryption Log</span>
        <button class="btn-icon" id="btn-close-log" title="Close log panel" aria-label="Close encryption log">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <line x1="18" y1="6" x2="6" y2="18"/>
            <line x1="6" y1="6" x2="18" y2="18"/>
          </svg>
        </button>
      </div>
      <div class="crypto-log__entries" id="log-entries"></div>
    `;

    this.entriesEl = this.element.querySelector('#log-entries');

    this.element.querySelector('#btn-close-log').addEventListener('click', () => {
      this.hide();
      this.onClose();
    });

    this.container.appendChild(this.element);
  }

  /**
   * Add a log entry
   * @param {object} entry
   * @param {'encrypt'|'decrypt'|'key-exchange'|'error'|'info'} entry.type - Entry category
   * @param {string} entry.label - Short label (e.g., "AES-GCM Encrypt")
   * @param {string} entry.data - Detailed data (e.g., ciphertext hex)
   */
  addEntry({ type, label, data }) {
    const time = new Date().toLocaleTimeString('en-US', {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });

    const typeLabels = {
      'encrypt': '🟢 ENCRYPT',
      'decrypt': '🔵 DECRYPT',
      'key-exchange': '🟣 KEY EXCHANGE',
      'error': '🔴 ERROR',
      'info': '⚪ INFO',
    };

    const entry = document.createElement('div');
    entry.className = `log-entry ${type} anim-fade-in`;
    entry.innerHTML = `
      <div class="log-entry__type" style="color: var(--${this._getColor(type)})">${typeLabels[type] || type.toUpperCase()}</div>
      <div class="log-entry__label">${this._escapeHtml(label)}</div>
      <div class="log-entry__data">${this._escapeHtml(data)}</div>
      <div class="log-entry__time">${time}</div>
    `;

    this.entriesEl.appendChild(entry);
    this._scrollToBottom();
  }

  /**
   * Get CSS color variable name for entry type
   * @param {string} type
   * @returns {string}
   */
  _getColor(type) {
    const map = {
      'encrypt': 'green',
      'decrypt': 'cyan',
      'key-exchange': 'purple',
      'error': 'red',
      'info': 'text-secondary',
    };
    return map[type] || 'text-secondary';
  }

  /** Show the log panel */
  show() {
    this.visible = true;
    this.element.classList.remove('hidden');
  }

  /** Hide the log panel */
  hide() {
    this.visible = false;
    this.element.classList.add('hidden');
  }

  /** Toggle visibility */
  toggle() {
    if (this.visible) {
      this.hide();
    } else {
      this.show();
    }
  }

  /** Clear all entries */
  clear() {
    this.entriesEl.innerHTML = '';
  }

  /** Scroll entries to bottom */
  _scrollToBottom() {
    requestAnimationFrame(() => {
      this.entriesEl.scrollTop = this.entriesEl.scrollHeight;
    });
  }

  /** Escape HTML */
  _escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }
}

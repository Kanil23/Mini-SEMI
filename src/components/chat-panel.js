/**
 * Chat Panel Component
 * Renders the chat message area, input form, and handles message display.
 */

export class ChatPanel {
  /**
   * @param {HTMLElement} container - Parent element to render into
   * @param {object} options
   * @param {Function} options.onSendMessage - Callback when user sends a message
   * @param {Function} options.onTyping - Callback for typing indicator
   */
  constructor(container, { onSendMessage, onTyping }) {
    this.container = container;
    this.onSendMessage = onSendMessage;
    this.onTyping = onTyping;
    this.element = null;
    this.messagesEl = null;
    this.inputEl = null;
    this.sendBtn = null;
    this.emptyState = null;
    this.typingIndicator = null;
    this.enabled = false;
    this._typingTimeout = null;
    this._lastTypingState = false;
    this._render();
  }

  _render() {
    this.element = document.createElement('div');
    this.element.className = 'chat-area';
    this.element.innerHTML = `
      <div class="chat-messages" id="chat-messages">
        <div class="empty-chat" id="empty-chat">
          <span class="empty-chat__icon">💬</span>
          <span class="empty-chat__text">Messages will appear here</span>
          <span class="empty-chat__subtext">Send an encrypted message to begin</span>
        </div>
      </div>
      <div class="typing-indicator" id="typing-indicator" style="display:none;">
        <span class="typing-indicator__dots">
          <span class="typing-dot"></span>
          <span class="typing-dot"></span>
          <span class="typing-dot"></span>
        </span>
        <span class="typing-indicator__text">Peer is typing...</span>
      </div>
      <div class="chat-input">
        <form class="chat-input__form" id="chat-form">
          <input
            type="text"
            class="chat-input__field"
            id="chat-input-field"
            placeholder="Type an encrypted message..."
            autocomplete="off"
            disabled
          />
          <button type="submit" class="chat-input__send" id="chat-send-btn" disabled title="Send encrypted message" aria-label="Send message">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <line x1="22" y1="2" x2="11" y2="13"/>
              <polygon points="22 2 15 22 11 13 2 9 22 2"/>
            </svg>
          </button>
        </form>
      </div>
    `;

    this.messagesEl = this.element.querySelector('#chat-messages');
    this.emptyState = this.element.querySelector('#empty-chat');
    this.inputEl = this.element.querySelector('#chat-input-field');
    this.sendBtn = this.element.querySelector('#chat-send-btn');
    this.typingIndicator = this.element.querySelector('#typing-indicator');

    // Form submission
    const form = this.element.querySelector('#chat-form');
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      this._handleSend();
    });

    // Typing detection
    this.inputEl.addEventListener('input', () => {
      if (!this.enabled) return;

      if (!this._lastTypingState) {
        this._lastTypingState = true;
        this.onTyping(true);
      }

      clearTimeout(this._typingTimeout);
      this._typingTimeout = setTimeout(() => {
        this._lastTypingState = false;
        this.onTyping(false);
      }, 1500);
    });

    this.container.appendChild(this.element);
  }

  /** Handle sending a message */
  _handleSend() {
    const text = this.inputEl.value.trim();
    if (!text || !this.enabled) return;

    this.onSendMessage(text);
    this.inputEl.value = '';
    this._lastTypingState = false;
    clearTimeout(this._typingTimeout);
    this.onTyping(false);
  }

  /**
   * Enable/disable the chat input
   * @param {boolean} enabled
   */
  setEnabled(enabled) {
    this.enabled = enabled;
    this.inputEl.disabled = !enabled;
    this.sendBtn.disabled = !enabled;
    if (enabled) {
      this.inputEl.placeholder = 'Type an encrypted message...';
      this.inputEl.focus();
    } else {
      this.inputEl.placeholder = 'Waiting for secure connection...';
    }
  }

  /**
   * Add a message to the chat
   * @param {object} message
   * @param {string} message.text - Plaintext message
   * @param {boolean} message.isSent - Whether this is a sent message (vs received)
   * @param {string} message.time - Formatted time string
   * @param {string} [message.cipherHex] - Hex-encoded ciphertext for tooltip
   * @param {string} [message.ivHex] - Hex-encoded IV for tooltip
   */
  addMessage({ text, isSent, time, cipherHex = '', ivHex = '' }) {
    // Hide empty state
    if (this.emptyState) {
      this.emptyState.style.display = 'none';
    }

    const msgEl = document.createElement('div');
    msgEl.className = `message ${isSent ? 'sent' : 'received'} anim-fade-in`;
    
    const tooltipData = cipherHex
      ? `Cipher: ${cipherHex.substring(0, 32)}...\nIV: ${ivHex}`
      : 'End-to-end encrypted';

    msgEl.innerHTML = `
      <div class="message__content">${this._escapeHtml(text)}</div>
      <div class="message__meta">
        <span class="message__lock" data-tooltip="${this._escapeAttr(tooltipData)}" title="🔒 Encrypted">🔒</span>
        <span class="message__time">${time}</span>
      </div>
    `;

    // Tooltip on hover for lock icon
    const lockEl = msgEl.querySelector('.message__lock');
    lockEl.addEventListener('mouseenter', (e) => this._showTooltip(e, tooltipData));
    lockEl.addEventListener('mouseleave', () => this._hideTooltip());

    this.messagesEl.appendChild(msgEl);
    this._scrollToBottom();
  }

  /**
   * Show/hide typing indicator
   * @param {boolean} isTyping
   */
  setTyping(isTyping) {
    this.typingIndicator.style.display = isTyping ? 'flex' : 'none';
    if (isTyping) this._scrollToBottom();
  }

  /** Scroll chat to the bottom */
  _scrollToBottom() {
    requestAnimationFrame(() => {
      this.messagesEl.scrollTop = this.messagesEl.scrollHeight;
    });
  }

  /** Show tooltip near an element */
  _showTooltip(event, text) {
    this._hideTooltip();
    const tooltip = document.createElement('div');
    tooltip.className = 'tooltip';
    tooltip.textContent = text;
    tooltip.style.left = `${event.clientX + 10}px`;
    tooltip.style.top = `${event.clientY + 10}px`;
    tooltip.id = 'active-tooltip';
    document.body.appendChild(tooltip);
  }

  /** Remove active tooltip */
  _hideTooltip() {
    const existing = document.getElementById('active-tooltip');
    if (existing) existing.remove();
  }

  /** Escape HTML to prevent XSS */
  _escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  /** Escape attribute value */
  _escapeAttr(str) {
    return str.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
}

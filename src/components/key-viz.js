/**
 * Key Exchange Visualization Component
 * Animated step-by-step pipeline showing the RSA key exchange process.
 */

const STEPS = [
  { id: 'generate', icon: '🔑', label: 'Generate RSA Key Pair' },
  { id: 'share', icon: '📤', label: 'Share Public Key' },
  { id: 'session', icon: '🔐', label: 'Generate AES Session Key' },
  { id: 'wrap', icon: '🔒', label: 'Encrypt Session Key' },
  { id: 'done', icon: '✅', label: 'Secure Channel Active' },
];

export class KeyExchangeViz {
  /**
   * @param {HTMLElement} container - Parent element to render into
   */
  constructor(container) {
    this.container = container;
    this.element = null;
    this.currentStep = -1;
    this.stepElements = [];
    this.connectorElements = [];
    this._render();
  }

  _render() {
    this.element = document.createElement('section');
    this.element.className = 'key-viz';
    this.element.id = 'key-exchange-viz';

    const title = document.createElement('div');
    title.className = 'key-viz__title';
    title.textContent = '⚡ Key Exchange Pipeline';
    this.element.appendChild(title);

    const pipeline = document.createElement('div');
    pipeline.className = 'key-viz__pipeline';

    STEPS.forEach((step, index) => {
      // Step element
      const stepEl = document.createElement('div');
      stepEl.className = 'key-viz__step';
      stepEl.dataset.step = step.id;
      stepEl.innerHTML = `
        <div class="step__icon">
          <span class="step__emoji">${step.icon}</span>
          <span class="step__check">✓</span>
        </div>
        <span class="step__label">${step.label}</span>
        <span class="step__detail"></span>
      `;
      this.stepElements.push(stepEl);
      pipeline.appendChild(stepEl);

      // Connector (between steps)
      if (index < STEPS.length - 1) {
        const connector = document.createElement('div');
        connector.className = 'key-viz__connector';
        connector.innerHTML = '<span class="connector__packet"></span>';
        this.connectorElements.push(connector);
        pipeline.appendChild(connector);
      }
    });

    this.element.appendChild(pipeline);
    this.container.appendChild(this.element);
  }

  /**
   * Advance to a specific step (0-indexed)
   * @param {number} stepIndex
   * @param {string} [detail] - Optional detail text (e.g., key fingerprint)
   */
  async setStep(stepIndex, detail = '') {
    if (stepIndex < 0 || stepIndex >= STEPS.length) return;

    // Complete all previous steps
    for (let i = 0; i < stepIndex; i++) {
      this.stepElements[i].classList.remove('active');
      this.stepElements[i].classList.add('completed');
      if (i < this.connectorElements.length) {
        this.connectorElements[i].classList.remove('active');
        this.connectorElements[i].classList.add('completed');
      }
    }

    // Activate the connector leading to this step
    if (stepIndex > 0 && stepIndex - 1 < this.connectorElements.length) {
      this.connectorElements[stepIndex - 1].classList.add('active');
      await this._delay(400);
      this.connectorElements[stepIndex - 1].classList.remove('active');
      this.connectorElements[stepIndex - 1].classList.add('completed');
    }

    // Activate current step
    const currentEl = this.stepElements[stepIndex];
    currentEl.classList.add('active');

    // Set detail text
    if (detail) {
      const detailEl = currentEl.querySelector('.step__detail');
      detailEl.textContent = detail;
    }

    this.currentStep = stepIndex;
  }

  /**
   * Mark a step as completed
   * @param {number} stepIndex
   * @param {string} [detail]
   */
  completeStep(stepIndex, detail = '') {
    if (stepIndex < 0 || stepIndex >= STEPS.length) return;

    const el = this.stepElements[stepIndex];
    el.classList.remove('active');
    el.classList.add('completed');

    if (detail) {
      const detailEl = el.querySelector('.step__detail');
      detailEl.textContent = detail;
    }

    // Mark connector as completed too
    if (stepIndex < this.connectorElements.length) {
      this.connectorElements[stepIndex].classList.add('completed');
    }
  }

  /** Complete all steps (channel established) */
  completeAll() {
    for (let i = 0; i < STEPS.length; i++) {
      this.completeStep(i);
    }
  }

  /** Reset visualization to initial state */
  reset() {
    this.currentStep = -1;
    this.stepElements.forEach((el) => {
      el.classList.remove('active', 'completed');
      const detail = el.querySelector('.step__detail');
      if (detail) detail.textContent = '';
    });
    this.connectorElements.forEach((el) => {
      el.classList.remove('active', 'completed');
    });
  }

  /** Utility delay */
  _delay(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}

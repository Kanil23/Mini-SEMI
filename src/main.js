/**
 * CryptoChat — Main Application
 * Orchestrates the crypto engine, communication channel, and all UI components.
 */

import './styles/index.css';
import './styles/animations.css';

import {
  generateRSAKeyPair,
  generateAESKey,
  exportPublicKey,
  importPublicKey,
  encryptSessionKey,
  decryptSessionKey,
  encryptMessage,
  decryptMessage,
  arrayBufferToHex,
  arrayBufferToBase64,
  base64ToArrayBuffer,
  getKeyFingerprint,
} from './crypto/crypto.js';

import { CryptoChannel } from './comms/channel.js';
import { CircuitBackground } from './components/circuit-bg.js';
import { Header } from './components/header.js';
import { KeyExchangeViz } from './components/key-viz.js';
import { ChatPanel } from './components/chat-panel.js';
import { CryptoLog } from './components/crypto-log.js';

class CryptoChatApp {
  constructor() {
    /** @type {CryptoKey} */
    this.rsaPublicKey = null;
    /** @type {CryptoKey} */
    this.rsaPrivateKey = null;
    /** @type {object} */
    this.rsaPublicKeyJwk = null;
    /** @type {string} */
    this.fingerprint = '';
    /** @type {CryptoKey} */
    this.aesSessionKey = null;
    /** @type {string|null} */
    this.peerId = null;
    /** @type {object|null} */
    this.peerPublicKeyJwk = null;
    /** @type {string} */
    this.peerFingerprint = '';
    /** @type {boolean} */
    this.isInitiator = false;
    /** @type {boolean} */
    this.secureChannelReady = false;

    // Components
    this.channel = null;
    this.circuitBg = null;
    this.header = null;
    this.keyViz = null;
    this.chatPanel = null;
    this.cryptoLog = null;
    this.waitingScreen = null;

    this.init();
  }

  async init() {
    const app = document.getElementById('app');
    app.classList.add('scan-line-overlay');

    // 1. Render circuit background
    this.circuitBg = new CircuitBackground(app);

    // 2. Render Header
    this.header = new Header(app, {
      onToggleLog: (active) => {
        if (active) {
          this.cryptoLog.show();
        } else {
          this.cryptoLog.hide();
        }
      },
    });

    // 3. Main content area
    const main = document.createElement('main');
    main.className = 'main';
    app.appendChild(main);

    // 4. Chat area wrapper
    const chatAreaWrapper = document.createElement('div');
    chatAreaWrapper.className = 'chat-area-wrapper';
    chatAreaWrapper.style.cssText = 'flex:1;display:flex;flex-direction:column;overflow:hidden;position:relative;';
    main.appendChild(chatAreaWrapper);

    // 5. Key Exchange Visualization
    this.keyViz = new KeyExchangeViz(chatAreaWrapper);

    // 6. Chat Panel
    this.chatPanel = new ChatPanel(chatAreaWrapper, {
      onSendMessage: (text) => this._handleSendMessage(text),
      onTyping: (isTyping) => this._handleTyping(isTyping),
    });

    // 7. Crypto Log
    this.cryptoLog = new CryptoLog(main, {
      onClose: () => {
        this.header.logActive = false;
      },
    });

    // 8. Waiting screen overlay
    this._renderWaitingScreen(chatAreaWrapper);

    // 9. Initialize cryptographic keys
    await this._initCrypto();

    // 10. Initialize communication channel
    this._initChannel();

    this.cryptoLog.addEntry({
      type: 'info',
      label: 'System Ready',
      data: `User ID: ${this.channel.userId}\nFingerprint: ${this.fingerprint}\n\nOpen this page in a new tab to connect with a peer.`,
    });
  }

  /** Generate RSA key pair and set up identity */
  async _initCrypto() {
    // Step 0: Start key exchange visualization
    await this.keyViz.setStep(0);

    this.cryptoLog.addEntry({
      type: 'key-exchange',
      label: 'Generating RSA-2048 Key Pair',
      data: 'Algorithm: RSA-OAEP\nModulus: 2048-bit\nHash: SHA-256\nUsage: wrapKey, unwrapKey',
    });

    // Generate RSA key pair
    const { publicKey, privateKey } = await generateRSAKeyPair();
    this.rsaPublicKey = publicKey;
    this.rsaPrivateKey = privateKey;

    // Export public key for sharing
    this.rsaPublicKeyJwk = await exportPublicKey(publicKey);
    this.fingerprint = await getKeyFingerprint(this.rsaPublicKeyJwk);

    this.keyViz.completeStep(0, this.fingerprint);

    this.cryptoLog.addEntry({
      type: 'key-exchange',
      label: 'RSA Key Pair Generated',
      data: `Public Key Fingerprint: ${this.fingerprint}\nKey Type: ${this.rsaPublicKeyJwk.kty}\nAlgorithm: ${this.rsaPublicKeyJwk.alg}`,
    });

    // Update header
    this.header.setFingerprint(this.fingerprint);
  }

  /** Set up the BroadcastChannel and event listeners */
  _initChannel() {
    this.channel = new CryptoChannel();

    // Peer discovered
    this.channel.on('peer-discovered', async ({ peerId, publicKeyJwk }) => {
      if (this.secureChannelReady) return; // Already connected

      this.peerId = peerId;
      this.peerPublicKeyJwk = publicKeyJwk;
      this.peerFingerprint = await getKeyFingerprint(publicKeyJwk);

      // Hide waiting screen
      this._hideWaitingScreen();

      this.cryptoLog.addEntry({
        type: 'key-exchange',
        label: 'Peer Discovered',
        data: `Peer ID: ${peerId}\nPeer Fingerprint: ${this.peerFingerprint}`,
      });

      // Advance viz: sharing public key
      await this.keyViz.setStep(1, this.peerFingerprint);
      this.keyViz.completeStep(1);

      // Determine who initiates the key exchange (lexicographically lower ID)
      this.isInitiator = this.channel.userId < peerId;

      if (this.isInitiator) {
        await this._initiateKeyExchange(publicKeyJwk);
      }
    });

    // Session key received
    this.channel.on('session-key-received', async ({ wrappedKey, senderId }) => {
      if (this.secureChannelReady) return;

      this.cryptoLog.addEntry({
        type: 'decrypt',
        label: 'Received Wrapped AES Session Key',
        data: `From: ${senderId}\nWrapped Key (Base64): ${wrappedKey.substring(0, 40)}...`,
      });

      try {
        // Unwrap the AES session key using our RSA private key
        const wrappedKeyBuffer = base64ToArrayBuffer(wrappedKey);
        this.aesSessionKey = await decryptSessionKey(wrappedKeyBuffer, this.rsaPrivateKey);

        this.cryptoLog.addEntry({
          type: 'decrypt',
          label: 'AES Session Key Decrypted',
          data: 'Successfully unwrapped AES-GCM-256 session key using RSA private key.',
        });

        // Complete visualization
        await this.keyViz.setStep(3, 'Key Received');
        this.keyViz.completeStep(3);
        await this.keyViz.setStep(4, '🔓 Decrypted');
        this.keyViz.completeStep(4);

        this._establishSecureChannel();
      } catch (err) {
        this.cryptoLog.addEntry({
          type: 'error',
          label: 'Failed to Decrypt Session Key',
          data: err.message,
        });
      }
    });

    // Encrypted message received
    this.channel.on('message-received', async ({ ciphertext, iv, senderId }) => {
      if (!this.aesSessionKey) return;

      try {
        const cipherBuf = base64ToArrayBuffer(ciphertext);
        const ivBuf = base64ToArrayBuffer(iv);

        const cipherHex = arrayBufferToHex(cipherBuf);
        const ivHex = arrayBufferToHex(ivBuf);

        this.cryptoLog.addEntry({
          type: 'decrypt',
          label: 'AES-GCM Decrypt',
          data: `Ciphertext: ${cipherHex.substring(0, 48)}...\nIV: ${ivHex}`,
        });

        const plaintext = await decryptMessage(cipherBuf, new Uint8Array(ivBuf), this.aesSessionKey);

        this.cryptoLog.addEntry({
          type: 'decrypt',
          label: 'Message Decrypted',
          data: `Plaintext: "${plaintext}"`,
        });

        this.chatPanel.addMessage({
          text: plaintext,
          isSent: false,
          time: this._formatTime(),
          cipherHex,
          ivHex,
        });
      } catch (err) {
        this.cryptoLog.addEntry({
          type: 'error',
          label: 'Decryption Failed',
          data: err.message,
        });
      }
    });

    // Peer typing
    this.channel.on('peer-typing', ({ isTyping }) => {
      this.chatPanel.setTyping(isTyping);
    });

    // Peer disconnected
    this.channel.on('peer-disconnected', ({ peerId }) => {
      this.cryptoLog.addEntry({
        type: 'info',
        label: 'Peer Disconnected',
        data: `Peer ${peerId} has left the chat.`,
      });

      this.header.setConnected(false);
      this.chatPanel.setEnabled(false);
      this.secureChannelReady = false;
      this.aesSessionKey = null;
      this.peerId = null;
      this.peerPublicKeyJwk = null;
      this.keyViz.reset();
      this._showWaitingScreen();

      // Re-announce to find new peers
      this.channel.announce(this.rsaPublicKeyJwk);
    });

    // Announce ourselves
    this.channel.announce(this.rsaPublicKeyJwk);
  }

  /**
   * Initiate the key exchange by generating and sending an AES session key
   * @param {object} peerPublicKeyJwk - The peer's RSA public key as JWK
   */
  async _initiateKeyExchange(peerPublicKeyJwk) {
    try {
      // Step 2: Generate AES session key
      await this.keyViz.setStep(2);

      this.aesSessionKey = await generateAESKey();

      this.cryptoLog.addEntry({
        type: 'encrypt',
        label: 'AES-GCM-256 Session Key Generated',
        data: 'Algorithm: AES-GCM\nKey Length: 256-bit\nUsage: encrypt, decrypt',
      });

      this.keyViz.completeStep(2);

      // Step 3: Encrypt session key with peer's RSA public key
      await this.keyViz.setStep(3);

      const peerPublicKey = await importPublicKey(peerPublicKeyJwk);
      const wrappedKey = await encryptSessionKey(this.aesSessionKey, peerPublicKey);
      const wrappedKeyBase64 = arrayBufferToBase64(wrappedKey);

      this.cryptoLog.addEntry({
        type: 'encrypt',
        label: 'Session Key Wrapped with RSA',
        data: `Wrapped Key (Base64): ${wrappedKeyBase64.substring(0, 40)}...\nTarget: ${this.peerFingerprint}`,
      });

      this.keyViz.completeStep(3);

      // Send the wrapped key to the peer
      this.channel.sendWrappedKey(this.peerId, wrappedKeyBase64);

      // Step 4: Done!
      await this.keyViz.setStep(4, '🔐 Sent');
      this.keyViz.completeStep(4);

      this._establishSecureChannel();
    } catch (err) {
      this.cryptoLog.addEntry({
        type: 'error',
        label: 'Key Exchange Failed',
        data: err.message,
      });
    }
  }

  /** Mark the secure channel as established and enable chat */
  _establishSecureChannel() {
    this.secureChannelReady = true;
    this.keyViz.completeAll();

    this.header.setConnected(true, this.peerFingerprint);
    this.chatPanel.setEnabled(true);

    this.cryptoLog.addEntry({
      type: 'info',
      label: '🔒 Secure Channel Established',
      data: `Peer: ${this.peerFingerprint}\nEncryption: AES-GCM-256\nKey Exchange: RSA-OAEP-2048\n\nAll messages are now end-to-end encrypted.`,
    });
  }

  /**
   * Handle sending a chat message
   * @param {string} text - Plaintext message to send
   */
  async _handleSendMessage(text) {
    if (!this.aesSessionKey || !this.secureChannelReady) return;

    try {
      // Encrypt the message
      const { ciphertext, iv } = await encryptMessage(text, this.aesSessionKey);

      const cipherBase64 = arrayBufferToBase64(ciphertext);
      const ivBase64 = arrayBufferToBase64(iv);
      const cipherHex = arrayBufferToHex(ciphertext);
      const ivHex = arrayBufferToHex(iv);

      this.cryptoLog.addEntry({
        type: 'encrypt',
        label: 'AES-GCM Encrypt',
        data: `Plaintext: "${text}"\nCiphertext: ${cipherHex.substring(0, 48)}...\nIV: ${ivHex}`,
      });

      // Send encrypted message through the channel
      this.channel.sendEncryptedMessage(cipherBase64, ivBase64);

      // Display in our own chat
      this.chatPanel.addMessage({
        text,
        isSent: true,
        time: this._formatTime(),
        cipherHex,
        ivHex,
      });
    } catch (err) {
      this.cryptoLog.addEntry({
        type: 'error',
        label: 'Encryption Failed',
        data: err.message,
      });
    }
  }

  /**
   * Handle typing indicator
   * @param {boolean} isTyping
   */
  _handleTyping(isTyping) {
    if (this.secureChannelReady) {
      this.channel.sendTypingIndicator(isTyping);
    }
  }

  /** Render the waiting screen overlay */
  _renderWaitingScreen(container) {
    this.waitingScreen = document.createElement('div');
    this.waitingScreen.className = 'waiting-screen';
    this.waitingScreen.id = 'waiting-screen';
    this.waitingScreen.innerHTML = `
      <div class="waiting-screen__icon anim-float">🔐</div>
      <h2 class="waiting-screen__title">Waiting for Peer Connection</h2>
      <p class="waiting-screen__subtitle">
        Open this page in another browser tab to establish an encrypted peer-to-peer connection.
        All encryption happens locally in your browser.
      </p>
      <div class="waiting-screen__hint">
        💡 Press <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>T</kbd> or duplicate this tab
      </div>
    `;
    container.appendChild(this.waitingScreen);
  }

  /** Hide the waiting screen */
  _hideWaitingScreen() {
    if (this.waitingScreen) {
      this.waitingScreen.style.opacity = '0';
      this.waitingScreen.style.transition = 'opacity 0.5s ease';
      setTimeout(() => {
        this.waitingScreen.style.display = 'none';
      }, 500);
    }
  }

  /** Show the waiting screen */
  _showWaitingScreen() {
    if (this.waitingScreen) {
      this.waitingScreen.style.display = '';
      this.waitingScreen.style.opacity = '1';
    }
  }

  /** Format current time for messages */
  _formatTime() {
    return new Date().toLocaleTimeString('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: true,
    });
  }
}

// Boot the app
new CryptoChatApp();

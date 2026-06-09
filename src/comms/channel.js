/**
 * @module comms/channel
 * @description BroadcastChannel-based communication layer for CryptoChat.
 * Manages inter-tab peer discovery, key exchange signaling, and encrypted
 * message transport using a simple event-driven protocol.
 */

/** @typedef {'ANNOUNCE' | 'KEY_EXCHANGE' | 'MESSAGE' | 'DISCONNECT' | 'TYPING'} MessageType */

/**
 * @typedef {Object} ChannelMessage
 * @property {MessageType} type    - The message type identifier.
 * @property {string} senderId     - UUID of the sending tab.
 * @property {string} [targetId]   - UUID of the intended recipient (for directed messages).
 * @property {*} payload           - Message-specific payload data.
 * @property {number} timestamp    - Unix epoch milliseconds when the message was created.
 */

/**
 * @typedef {Object} PeerInfo
 * @property {JsonWebKey} publicKeyJwk - The peer's RSA public key in JWK format.
 * @property {boolean} connected       - Whether the peer is currently connected.
 */

/**
 * Inter-tab communication channel for CryptoChat.
 *
 * Uses the BroadcastChannel API to coordinate peer discovery, exchange
 * RSA-wrapped AES session keys, and transport AES-GCM encrypted messages
 * between browser tabs.
 *
 * @fires CryptoChannel#peer-discovered
 * @fires CryptoChannel#session-key-received
 * @fires CryptoChannel#message-received
 * @fires CryptoChannel#peer-disconnected
 * @fires CryptoChannel#peer-typing
 *
 * @example
 * const channel = new CryptoChannel();
 *
 * channel.on('peer-discovered', ({ peerId, publicKeyJwk }) => {
 *   console.log('New peer:', peerId);
 * });
 *
 * channel.announce(myPublicKeyJwk);
 */
export class CryptoChannel {
  /** @type {string} Unique identifier for this tab/user instance. */
  userId;

  /** @type {BroadcastChannel} Underlying browser channel. */
  channel;

  /** @type {Map<string, Function[]>} Registered event listeners keyed by event name. */
  listeners;

  /** @type {Map<string, PeerInfo>} Known peers keyed by their userId. */
  peers;

  /**
   * Cached copy of our own public key JWK so we can re-announce
   * when a new peer is discovered.
   * @type {JsonWebKey | null}
   * @private
   */
  _ownPublicKeyJwk;

  constructor() {
    this.userId = crypto.randomUUID();
    this.channel = new BroadcastChannel('cryptochat-secure');
    this.listeners = new Map();
    this.peers = new Map();
    this._ownPublicKeyJwk = null;

    this._setupListener();

    // Automatically notify peers when this tab is closed or navigated away.
    this._beforeUnloadHandler = () => this.disconnect();
    window.addEventListener('beforeunload', this._beforeUnloadHandler);
  }

  // ---------------------------------------------------------------------------
  // Public API — Sending
  // ---------------------------------------------------------------------------

  /**
   * Broadcast an ANNOUNCE message so other tabs discover this peer.
   *
   * @param {JsonWebKey} publicKeyJwk - This tab's RSA public key in JWK format.
   */
  announce(publicKeyJwk) {
    this._ownPublicKeyJwk = publicKeyJwk;
    this._broadcast('ANNOUNCE', { publicKeyJwk });
  }

  /**
   * Send an RSA-wrapped AES session key to a specific peer.
   *
   * @param {string} targetId          - The recipient peer's userId.
   * @param {string} wrappedKeyBase64  - The AES session key wrapped (encrypted)
   *                                     with the target's RSA public key, encoded
   *                                     as a Base64 string.
   */
  sendWrappedKey(targetId, wrappedKeyBase64) {
    this._broadcast('KEY_EXCHANGE', { wrappedKey: wrappedKeyBase64 }, targetId);
  }

  /**
   * Broadcast an AES-GCM encrypted chat message to all peers.
   *
   * @param {string} ciphertext - Base64-encoded ciphertext.
   * @param {string} iv         - Base64-encoded initialisation vector.
   */
  sendEncryptedMessage(ciphertext, iv) {
    this._broadcast('MESSAGE', { ciphertext, iv });
  }

  /**
   * Broadcast a typing indicator to all peers.
   *
   * @param {boolean} isTyping - `true` when the user starts typing,
   *                             `false` when they stop.
   */
  sendTypingIndicator(isTyping) {
    this._broadcast('TYPING', { isTyping });
  }

  /**
   * Gracefully leave the channel. Sends a DISCONNECT message, removes the
   * `beforeunload` listener, and closes the underlying BroadcastChannel.
   */
  disconnect() {
    this._broadcast('DISCONNECT');
    window.removeEventListener('beforeunload', this._beforeUnloadHandler);
    this.channel.close();
  }

  // ---------------------------------------------------------------------------
  // Public API — Event System
  // ---------------------------------------------------------------------------

  /**
   * Register an event listener.
   *
   * @param {string}   event    - One of: `peer-discovered`, `session-key-received`,
   *                              `message-received`, `peer-disconnected`, `peer-typing`.
   * @param {Function} callback - Handler function invoked with event-specific data.
   */
  on(event, callback) {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, []);
    }
    this.listeners.get(event).push(callback);
  }

  /**
   * Remove a previously registered event listener.
   *
   * @param {string}   event    - The event name.
   * @param {Function} callback - The exact function reference that was registered.
   */
  off(event, callback) {
    const callbacks = this.listeners.get(event);
    if (!callbacks) return;

    const index = callbacks.indexOf(callback);
    if (index !== -1) {
      callbacks.splice(index, 1);
    }
  }

  // ---------------------------------------------------------------------------
  // Public API — Peer Queries
  // ---------------------------------------------------------------------------

  /**
   * Get the first connected peer's userId.
   * Useful for 1-on-1 chat scenarios where only one peer exists.
   *
   * @returns {string | undefined} The peer's userId, or `undefined` if no peer
   *                               is connected.
   */
  getPeerId() {
    for (const [peerId, info] of this.peers) {
      if (info.connected) {
        return peerId;
      }
    }
    return undefined;
  }

  /**
   * Check whether at least one connected peer exists.
   *
   * @returns {boolean} `true` if a connected peer is present.
   */
  hasPeer() {
    for (const info of this.peers.values()) {
      if (info.connected) {
        return true;
      }
    }
    return false;
  }

  // ---------------------------------------------------------------------------
  // Internal — Message Handling
  // ---------------------------------------------------------------------------

  /**
   * Wire up the BroadcastChannel `onmessage` handler. Routes incoming messages
   * to type-specific handlers after filtering out messages from ourselves.
   *
   * @private
   */
  _setupListener() {
    this.channel.onmessage = (event) => {
      /** @type {ChannelMessage} */
      const msg = event.data;

      // Ignore our own broadcasts.
      if (!msg || msg.senderId === this.userId) return;

      switch (msg.type) {
        case 'ANNOUNCE':
          this._handleAnnounce(msg);
          break;
        case 'KEY_EXCHANGE':
          this._handleKeyExchange(msg);
          break;
        case 'MESSAGE':
          this._handleMessage(msg);
          break;
        case 'DISCONNECT':
          this._handleDisconnect(msg);
          break;
        case 'TYPING':
          this._handleTyping(msg);
          break;
        default:
          // Unknown message type — silently ignore.
          break;
      }
    };
  }

  /**
   * Handle an incoming ANNOUNCE message.
   * Stores the peer, emits `peer-discovered`, and re-announces ourselves
   * if we already have a public key so the new peer learns about us.
   *
   * @param {ChannelMessage} msg
   * @private
   */
  _handleAnnounce(msg) {
    const { senderId, payload } = msg;
    const isNewPeer = !this.peers.has(senderId);

    // Store / update peer info.
    this.peers.set(senderId, {
      publicKeyJwk: payload.publicKeyJwk,
      connected: true,
    });

    /**
     * @event CryptoChannel#peer-discovered
     * @type {Object}
     * @property {string}     peerId       - The announcing peer's userId.
     * @property {JsonWebKey} publicKeyJwk - The peer's RSA public key.
     */
    this._emit('peer-discovered', {
      peerId: senderId,
      publicKeyJwk: payload.publicKeyJwk,
    });

    // If this is a new peer and we already have our own key, re-announce
    // so the newcomer discovers us too.
    if (isNewPeer && this._ownPublicKeyJwk) {
      this.announce(this._ownPublicKeyJwk);
    }
  }

  /**
   * Handle an incoming KEY_EXCHANGE message.
   * Only processes the message if it is directed at us.
   *
   * @param {ChannelMessage} msg
   * @private
   */
  _handleKeyExchange(msg) {
    // Directed message — only the intended target should process it.
    if (msg.targetId !== this.userId) return;

    /**
     * @event CryptoChannel#session-key-received
     * @type {Object}
     * @property {string} senderId   - The peer who sent the wrapped key.
     * @property {string} wrappedKey - Base64-encoded RSA-wrapped AES session key.
     */
    this._emit('session-key-received', {
      senderId: msg.senderId,
      wrappedKey: msg.payload.wrappedKey,
    });
  }

  /**
   * Handle an incoming MESSAGE (encrypted chat payload).
   *
   * @param {ChannelMessage} msg
   * @private
   */
  _handleMessage(msg) {
    /**
     * @event CryptoChannel#message-received
     * @type {Object}
     * @property {string} senderId   - The peer who sent the message.
     * @property {string} ciphertext - Base64-encoded AES-GCM ciphertext.
     * @property {string} iv         - Base64-encoded initialisation vector.
     */
    this._emit('message-received', {
      senderId: msg.senderId,
      ciphertext: msg.payload.ciphertext,
      iv: msg.payload.iv,
    });
  }

  /**
   * Handle an incoming DISCONNECT message.
   * Removes the peer from the known peers map and notifies listeners.
   *
   * @param {ChannelMessage} msg
   * @private
   */
  _handleDisconnect(msg) {
    const { senderId } = msg;
    this.peers.delete(senderId);

    /**
     * @event CryptoChannel#peer-disconnected
     * @type {Object}
     * @property {string} peerId - The userId of the peer that disconnected.
     */
    this._emit('peer-disconnected', { peerId: senderId });
  }

  /**
   * Handle an incoming TYPING indicator.
   *
   * @param {ChannelMessage} msg
   * @private
   */
  _handleTyping(msg) {
    /**
     * @event CryptoChannel#peer-typing
     * @type {Object}
     * @property {string}  peerId   - The peer who is typing.
     * @property {boolean} isTyping - Whether the peer is currently typing.
     */
    this._emit('peer-typing', {
      peerId: msg.senderId,
      isTyping: msg.payload.isTyping,
    });
  }

  // ---------------------------------------------------------------------------
  // Internal — Utilities
  // ---------------------------------------------------------------------------

  /**
   * Build and post a protocol message on the BroadcastChannel.
   *
   * @param {MessageType} type       - The message type.
   * @param {*}           [payload]  - Optional payload data.
   * @param {string}      [targetId] - Optional recipient userId for directed messages.
   * @private
   */
  _broadcast(type, payload = null, targetId = null) {
    /** @type {ChannelMessage} */
    const message = {
      type,
      senderId: this.userId,
      payload,
      timestamp: Date.now(),
    };

    if (targetId) {
      message.targetId = targetId;
    }

    this.channel.postMessage(message);
  }

  /**
   * Emit an event to all registered listeners for the given event name.
   *
   * @param {string} event - The event name.
   * @param {*}      data  - Data to pass to each listener callback.
   * @private
   */
  _emit(event, data) {
    const callbacks = this.listeners.get(event);
    if (!callbacks || callbacks.length === 0) return;

    for (const cb of callbacks) {
      try {
        cb(data);
      } catch (err) {
        console.error(`[CryptoChannel] Error in '${event}' listener:`, err);
      }
    }
  }
}

export default CryptoChannel;

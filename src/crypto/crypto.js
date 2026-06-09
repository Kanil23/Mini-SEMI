/**
 * CryptoChat — Crypto Engine Module
 *
 * Pure ES module providing end-to-end encryption primitives built on the
 * Web Crypto API.  No external dependencies.
 *
 * Algorithms:
 *   • RSA-OAEP  (2048-bit) — asymmetric key exchange / key wrapping
 *   • AES-GCM   (256-bit)  — symmetric message encryption
 *   • SHA-256               — hashing for key fingerprints
 */

// ---------------------------------------------------------------------------
// Key Generation
// ---------------------------------------------------------------------------

/**
 * Generate an RSA-OAEP 2048-bit key pair for key wrapping / unwrapping.
 *
 * @returns {Promise<{ publicKey: CryptoKey, privateKey: CryptoKey }>}
 * @throws {Error} If key generation fails.
 */
export async function generateRSAKeyPair() {
  try {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]), // 65537
        hash: 'SHA-256',
      },
      true, // extractable — needed for export / wrap
      ['wrapKey', 'unwrapKey'],
    );

    return { publicKey: keyPair.publicKey, privateKey: keyPair.privateKey };
  } catch (error) {
    throw new Error(`RSA key-pair generation failed: ${error.message}`);
  }
}

/**
 * Generate a 256-bit AES-GCM session key.
 *
 * The key is created as *extractable* so it can be wrapped (encrypted) with
 * an RSA public key for secure transport.
 *
 * @returns {Promise<CryptoKey>} The generated AES-GCM key.
 * @throws {Error} If key generation fails.
 */
export async function generateAESKey() {
  try {
    return await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true, // extractable — required for wrapping
      ['encrypt', 'decrypt'],
    );
  } catch (error) {
    throw new Error(`AES key generation failed: ${error.message}`);
  }
}

// ---------------------------------------------------------------------------
// Key Export / Import
// ---------------------------------------------------------------------------

/**
 * Export an RSA public key to JWK format for transmission.
 *
 * @param {CryptoKey} publicKey — The RSA-OAEP public CryptoKey.
 * @returns {Promise<JsonWebKey>} The JWK representation of the key.
 * @throws {Error} If the export fails.
 */
export async function exportPublicKey(publicKey) {
  try {
    return await crypto.subtle.exportKey('jwk', publicKey);
  } catch (error) {
    throw new Error(`Public key export failed: ${error.message}`);
  }
}

/**
 * Import a JWK object as an RSA-OAEP public CryptoKey.
 *
 * The imported key is configured for `wrapKey` usage so the holder can wrap
 * (encrypt) AES session keys destined for the key owner.
 *
 * @param {JsonWebKey} jwk — JWK representation of an RSA-OAEP public key.
 * @returns {Promise<CryptoKey>} The imported CryptoKey.
 * @throws {Error} If the import fails.
 */
export async function importPublicKey(jwk) {
  try {
    return await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['wrapKey'],
    );
  } catch (error) {
    throw new Error(`Public key import failed: ${error.message}`);
  }
}

// ---------------------------------------------------------------------------
// Session-Key Wrapping / Unwrapping  (RSA-OAEP envelope)
// ---------------------------------------------------------------------------

/**
 * Wrap (encrypt) an AES session key with the recipient's RSA public key.
 *
 * @param {CryptoKey}  aesKey              — The AES-GCM session key to wrap.
 * @param {CryptoKey}  recipientPublicKey  — The recipient's RSA-OAEP public key.
 * @returns {Promise<ArrayBuffer>} The wrapped key bytes.
 * @throws {Error} If wrapping fails.
 */
export async function encryptSessionKey(aesKey, recipientPublicKey) {
  try {
    return await crypto.subtle.wrapKey(
      'raw',
      aesKey,
      recipientPublicKey,
      { name: 'RSA-OAEP' },
    );
  } catch (error) {
    throw new Error(`Session key encryption (wrap) failed: ${error.message}`);
  }
}

/**
 * Unwrap (decrypt) an AES session key using the holder's RSA private key.
 *
 * @param {ArrayBuffer} wrappedKeyBuffer — The wrapped key bytes.
 * @param {CryptoKey}   privateKey       — The holder's RSA-OAEP private key.
 * @returns {Promise<CryptoKey>} The unwrapped AES-GCM session key.
 * @throws {Error} If unwrapping fails.
 */
export async function decryptSessionKey(wrappedKeyBuffer, privateKey) {
  try {
    return await crypto.subtle.unwrapKey(
      'raw',
      wrappedKeyBuffer,
      privateKey,
      { name: 'RSA-OAEP' },
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'],
    );
  } catch (error) {
    throw new Error(`Session key decryption (unwrap) failed: ${error.message}`);
  }
}

// ---------------------------------------------------------------------------
// Message Encryption / Decryption  (AES-GCM)
// ---------------------------------------------------------------------------

/**
 * Encrypt a plaintext message with AES-GCM.
 *
 * A fresh 12-byte IV is generated for every call to ensure nonce uniqueness.
 *
 * @param {string}    plaintext — The message to encrypt (UTF-8).
 * @param {CryptoKey} aesKey    — The AES-GCM session key.
 * @returns {Promise<{ ciphertext: ArrayBuffer, iv: Uint8Array }>}
 * @throws {Error} If encryption fails.
 */
export async function encryptMessage(plaintext, aesKey) {
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(plaintext);

    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      encoded,
    );

    return { ciphertext, iv };
  } catch (error) {
    throw new Error(`Message encryption failed: ${error.message}`);
  }
}

/**
 * Decrypt an AES-GCM ciphertext back to a UTF-8 plaintext string.
 *
 * @param {ArrayBuffer} ciphertext — The encrypted bytes (includes GCM tag).
 * @param {Uint8Array}  iv         — The 12-byte initialisation vector used during encryption.
 * @param {CryptoKey}   aesKey     — The AES-GCM session key.
 * @returns {Promise<string>} The decrypted plaintext.
 * @throws {Error} If decryption fails (e.g., wrong key or tampered data).
 */
export async function decryptMessage(ciphertext, iv, aesKey) {
  try {
    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      ciphertext,
    );

    return new TextDecoder().decode(decrypted);
  } catch (error) {
    throw new Error(`Message decryption failed: ${error.message}`);
  }
}

// ---------------------------------------------------------------------------
// Encoding Utilities
// ---------------------------------------------------------------------------

/**
 * Convert an ArrayBuffer to a lowercase hex string.
 *
 * @param {ArrayBuffer} buffer — The buffer to convert.
 * @returns {string} Hex-encoded string (e.g. `'0a1b2c3d'`).
 * @throws {Error} If conversion fails.
 */
export function arrayBufferToHex(buffer) {
  try {
    const bytes = new Uint8Array(buffer);
    return Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch (error) {
    throw new Error(`ArrayBuffer → hex conversion failed: ${error.message}`);
  }
}

/**
 * Convert a hex string to an ArrayBuffer.
 *
 * @param {string} hex — An even-length hex string (e.g. `'0a1b2c3d'`).
 * @returns {ArrayBuffer}
 * @throws {Error} If the input is not valid hex or conversion fails.
 */
export function hexToArrayBuffer(hex) {
  try {
    if (typeof hex !== 'string' || hex.length % 2 !== 0) {
      throw new Error('Input must be an even-length hex string');
    }

    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      const byte = parseInt(hex.substring(i, i + 2), 16);
      if (Number.isNaN(byte)) {
        throw new Error(`Invalid hex characters at position ${i}`);
      }
      bytes[i / 2] = byte;
    }

    return bytes.buffer;
  } catch (error) {
    throw new Error(`Hex → ArrayBuffer conversion failed: ${error.message}`);
  }
}

/**
 * Convert an ArrayBuffer to a Base64-encoded string (safe for JSON transport).
 *
 * @param {ArrayBuffer} buffer — The buffer to encode.
 * @returns {string} Base64 string.
 * @throws {Error} If conversion fails.
 */
export function arrayBufferToBase64(buffer) {
  try {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  } catch (error) {
    throw new Error(`ArrayBuffer → Base64 conversion failed: ${error.message}`);
  }
}

/**
 * Convert a Base64-encoded string back to an ArrayBuffer.
 *
 * @param {string} base64 — Base64 string.
 * @returns {ArrayBuffer}
 * @throws {Error} If the input is not valid Base64 or conversion fails.
 */
export function base64ToArrayBuffer(base64) {
  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  } catch (error) {
    throw new Error(`Base64 → ArrayBuffer conversion failed: ${error.message}`);
  }
}

// ---------------------------------------------------------------------------
// Key Fingerprinting
// ---------------------------------------------------------------------------

/**
 * Compute a short fingerprint for a public key (JWK).
 *
 * The fingerprint is the first 16 hex characters of the SHA-256 hash of the
 * canonical (JSON-stringified) JWK, prefixed with `0x`.
 *
 * @param {JsonWebKey} publicKeyJwk — The JWK representation of the public key.
 * @returns {Promise<string>} A fingerprint string like `'0x3a7f2b1c4e9d0f82'`.
 * @throws {Error} If fingerprint computation fails.
 */
export async function getKeyFingerprint(publicKeyJwk) {
  try {
    const encoded = new TextEncoder().encode(JSON.stringify(publicKeyJwk));
    const hashBuffer = await crypto.subtle.digest('SHA-256', encoded);
    const fullHex = arrayBufferToHex(hashBuffer);

    return `0x${fullHex.substring(0, 16)}`;
  } catch (error) {
    throw new Error(`Key fingerprint computation failed: ${error.message}`);
  }
}

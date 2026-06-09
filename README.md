# 🔐 CryptoChat — End-to-End Encrypted Chat

CryptoChat is a futuristic, sci-fi-themed, zero-dependency, real-time encrypted chat application running entirely in the browser. It demonstrates **hybrid cryptography** (asymmetric key exchange combined with symmetric message encryption) using the native **Web Crypto API**.

Multi-tab communication is achieved via the browser's `BroadcastChannel` API, simulating a local peer-to-peer network without requiring a backend server.

---

## 🚀 Live Demo & Deployment

The application is fully optimized for **Vercel** deployment. You can easily host it on your Vercel account.

1. **Connect your GitHub** account to Vercel.
2. Click **Add New Project** and import the `Asymmetric_Encription` repository.
3. Vercel automatically detects the Vite configuration. Click **Deploy**.

---

## 🔒 Cryptographic Architecture

CryptoChat implements a hybrid encryption scheme:
*   **Asymmetric Encryption (RSA-OAEP 2048-bit)**: Used for secure identity announcement and session key exchange.
*   **Symmetric Encryption (AES-GCM 256-bit)**: Used for high-speed, authenticated encryption of actual message payloads.
*   **SHA-256 Key Fingerprinting**: Used to verify the integrity and identity of peer public keys.

### Cryptographic Handshake Protocol

```mermaid
graph TD
    A[Tab A: Generate RSA-2048 Pair] --> B[Tab B: Generate RSA-2048 Pair]
    A -->|1. ANNOUNCE Public Key| BC[Broadcast Channel]
    B -->|1. ANNOUNCE Public Key| BC
    
    subgraph Handshake Setup
        BC -->|2. Exchange Keys| Exchange{Peer Discovered?}
    end
    
    Exchange -->|Yes (Initiator check)| Initiator[Tab A: Initiator ID < Tab B ID]
    Initiator -->|3. Generate AES-GCM-256 Session Key| Wrap[Tab A: Encrypt AES Key with Tab B's RSA Public Key]
    Wrap -->|4. KEY_EXCHANGE (Wrapped Key)| BC
    BC -->|5. Deliver Key| Decrypt[Tab B: Decrypt AES Key with Tab B's RSA Private Key]
    
    Decrypt --> Establish[Secure Channel Established]
    Establish -->|6. Encrypted Chat bubbles| AES[Symmetric AES-GCM Encryption]
```

### 5-Step Handshake Breakdown:
1.  **RSA Key Generation**: Both peers generate an ephemeral `RSA-OAEP-2048` key pair locally.
2.  **Public Key Share**: Peers broadcast their public keys. A cryptographic fingerprint (SHA-256) is computed and displayed for visual verification.
3.  **Session Key Generation**: The peer with the lexicographically smaller ID acts as the initiator and generates a single-use `AES-GCM-256` symmetric session key.
4.  **Key Wrapping (RSA Encryption)**: The initiator encrypts (wraps) the AES session key using the peer's RSA public key. The wrapped key is transmitted to the peer.
5.  **Key Unwrapping (RSA Decryption)**: The peer receives the wrapped key and decrypts (unwraps) it using their RSA private key. Both tabs now share the exact same AES session key securely.
6.  **Secure Channel**: All subsequent messages are encrypted using the shared AES key with a unique, randomized Initialization Vector (IV) for every message.

---

## 🌌 UI/UX Design Features

*   **Futuristic Cyberpunk Aesthetic**: Sleek glassmorphism header, deep neon cyan and purple accents, and custom font weights.
*   **Interactive Key Visualizer**: An animated, color-coded 5-step pipeline that visualizes the cryptographic handshake in real-time.
*   **Real-time Cryptographic Logs**: A slide-out debugging panel detailing every operation, including algorithm specifications, hex encodings, Base64 strings, public/private usage flags, and key fingerprints.
*   **Dynamic Background**: Interactive HTML5 Canvas animation simulating circuit boards, nodes, and pulsing data packets.
*   **CRT Scanline overlay**: A retro-futuristic sweeping scanline filter enhancing the cybersecurity lab atmosphere.

---

## 🛠️ File Structure

```
├── public/
│   └── favicon.svg          # Animated gradient lock icon
├── src/
│   ├── comms/
│   │   └── channel.js       # BroadcastChannel communication layer
│   ├── components/
│   │   ├── chat-panel.js    # Message interface & typing indicators
│   │   ├── circuit-bg.js    # Canvas animation engine
│   │   ├── crypto-log.js    # Slide-out real-time console/logs
│   │   ├── header.js        # Status bar and key fingerprints
│   │   └── key-viz.js       # Handshake visualizer
│   ├── crypto/
│   │   └── crypto.js        # Core Web Crypto wrapper (RSA + AES)
│   ├── styles/
│   │   ├── animations.css   # Custom CSS transitions & animations
│   │   └── index.css        # Glassmorphism design tokens & layout
│   └── main.js              # Application orchestrator
├── index.html               # Main entry point & SEO Meta
├── package.json             # Vite config & dev dependencies
├── vercel.json              # Vercel deployment directives
└── README.md                # Project documentation
```

---

## 💻 Local Development Setup

To run the application locally on your machine:

1.  **Clone the repository**:
    ```bash
    git clone https://github.com/Kanil23/Asymmetric_Encription.git
    cd Asymmetric_Encription
    ```
2.  **Install dependencies**:
    ```bash
    npm install
    ```
3.  **Start the development server**:
    ```bash
    npm run dev
    ```
4.  **Test the chat**:
    Open the local server URL (usually `http://localhost:5173/`) in **two separate tabs or windows side-by-side** and witness the secure handshake establish itself automatically!

---

## 📄 License

This project is licensed under the MIT License.

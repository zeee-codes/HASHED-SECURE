# 🔐 HashCraft — Cryptographic Checksum & Entropy Suite

[![Next.js Version](https://img.shields.io/badge/Next.js-16.2.1-black?style=for-the-badge&logo=nextdotjs&logoColor=white)](https://nextjs.org)
[![React Version](https://img.shields.io/badge/React-19.2.4-blue?style=for-the-badge&logo=react&logoColor=white)](https://react.dev)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-v4.0-38bdf8?style=for-the-badge&logo=tailwindcss&logoColor=white)](https://tailwindcss.com)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0-blue?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](https://opensource.org/licenses/MIT)

**HashCraft** is a high-fidelity, security-first developer dashboard for client-side cryptographic hashing, checksum verification, password entropy assessment, and local file validation.

Every operation is compiled entirely in-browser. By combining the native hardware-accelerated **Web Crypto API** (for lightning-fast, zero-heap-crash file processing) and **CryptoJS** (for legacy MD5 and SHA-3-256 compatibility), HashCraft guarantees that no plaintexts, salts, files, or key phrases ever touch a remote server.

---

## ⚡ Interactive Workspace Tabs

HashCraft features a full-bleed, responsive cyber-terminal user interface with 6 specialized views:

1.  **⌂ Dashboard Home:** A high-level overview of the application with interactive navigation cards, instant tab links, and a live running clock.
2.  **# Hash Generator:** Live text hashing with concurrent generation across multiple algorithms (MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA-3-256). Provides real-time metrics for character length, byte sizing (UTF-8), Shannon entropy, and compilation delay. Supports hexadecimal, uppercase HEX, and Base64 outputs.
3.  **≡ Compare / Verify:** Dual-payload verification matrix. Compares two text blocks, or checks a text block against a known signature. Features mismatch highlighting showing character divergence counts.
4.  **🛡️ Password Strength:** In-depth password vulnerability analyzer. Evaluates password entropy, charset scope size, and estimates GPU brute-force crack time. Includes a password checklist validation engine and a cryptographically secure random password generator (`crypto.getRandomValues`).
5.  **◫ File Cryptography:** Secure drag-and-drop file signature compiler. Generates hashes of local files. Features a hybrid execution pipeline (Web Crypto API + CryptoJS) to hash large files asynchronously without browser UI locks, plus an integrated package integrity checker.
6.  **ℹ Algorithm Library:** A reference table cataloging block sizes, round counts, and NIST safety ratings for all major algorithms, along with deep-dives into core hashing properties (Preimage Resistance, Collision Resistance, Avalanche Effect, and Determinism).

---

## 📊 Architecture & Data Flow

```mermaid
sequenceDiagram
    autonumber
    actor User as User Interface (Browser)
    participant WC as Web Crypto API (SubtleCrypto)
    participant CJS as CryptoJS Engine
    participant OS as Local File System
    
    rect rgb(20, 20, 35)
        Note over User, CJS: Live Hashing Flow (Text)
        User->>User: Enter text & optional salt
        User->>CJS: Compute Hash (MD5, SHA-3) OR
        User->>WC: Compute Hash (SHA-256, SHA-512)
        WC-->>User: Binary Buffer -> Convert to Hex / Base64
        CJS-->>User: Hex / Base64 Result
        User->>User: Update UI counters & stats
    end

    rect rgb(30, 45, 30)
        Note over User, OS: Asynchronous File Digest Flow
        User->>OS: Drag & drop file (Blob / File)
        User->>User: Read file as ArrayBuffer
        alt Algorithm is SHA-1, SHA-256 or SHA-512
            User->>WC: crypto.subtle.digest(Algorithm, ArrayBuffer)
            WC-->>User: Async hardware hash (Fast, No memory leak)
        else Algorithm is MD5, SHA-3 or SHA-384
            User->>CJS: CryptoJS.MD5 / SHA3 (WordArray)
            CJS-->>User: Fallback WordArray digest
        end
        User->>User: Display check sum speed & integrity match status
    end
```

---

## 🛠️ Tech Stack & Dependencies

*   **Framework:** [Next.js 16 (App Router)](https://nextjs.org)
*   **View Library:** [React 19](https://react.dev)
*   **Styling Engine:** [Tailwind CSS v4](https://tailwindcss.com) (Modern utility configuration with PostCSS bindings)
*   **Language:** [TypeScript 5](https://www.typescriptlang.org)
*   **Cryptography Libraries:** Natively integrated [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) and [CryptoJS 4.2.0](https://github.com/brix/crypto-js).

---

## 📂 Project Structure

```bash
hash-generator/
├── app/
│   ├── lib/
│   │   └── hash.ts           # Core cryptographic logic (hybrid Web Crypto & CryptoJS helper)
│   ├── globals.css            # Base Tailwind v4 styles, custom scrollbars & cyber CRT styling
│   ├── layout.tsx             # Root layout setup & font configurations
│   └── page.tsx               # Master single-page app containing all tab states and handlers
├── public/                    # Favicons and vector icons
├── next.config.ts             # Next.js bundler settings
├── tsconfig.json              # TypeScript compilation rules
└── package.json               # Package declarations & scripts
```

---

## ⚙️ Local Development Setup

To run this project locally, you must have [Node.js](https://nodejs.org) (v18.x or higher) installed.

### 1. Clone and Install
```bash
git clone https://github.com/zeee-codes/HASHED-SECURE.git
cd HASHED-SECURE
npm install
```

### 2. Run Dev Server
```bash
npm run dev
```
Open [http://localhost:3000](http://localhost:3000) in your web browser.

### 3. Production Build
Compile optimized production bundles for static hosting:
```bash
npm run build
npm run start
```

---

## 🔒 Security Statement

HashCraft is static and serverless. All calculations take place directly in the JS sandbox of your browser.
*   Your passwords are never stored, logged, or sent over HTTPS/WSS channels.
*   Large binaries are read into your local browser RAM via `FileReader.readAsArrayBuffer` and hashed locally. No server receives the files.
*   You can load the website, disconnect your internet connection entirely (Offline Mode), and utilize all features securely.

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for more details.

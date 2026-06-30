# 🔐 HASHED // SECURE

[![Next.js Version](https://img.shields.io/badge/Next.js-16.2.1-black?style=for-the-badge&logo=nextdotjs&logoColor=white)](https://nextjs.org)
[![React Version](https://img.shields.io/badge/React-19.2.4-blue?style=for-the-badge&logo=react&logoColor=white)](https://react.dev)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-v4.0-38bdf8?style=for-the-badge&logo=tailwindcss&logoColor=white)](https://tailwindcss.com)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0-blue?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](https://opensource.org/licenses/MIT)

An ultra-fast, security-first cryptographic hashing and file integrity toolkit. Built using **Next.js 16**, **React 19**, **Tailwind CSS v4**, and **TypeScript**. 

By executing all cryptographic operations directly in the user's browser via the native Web Crypto API, **HASHED // SECURE** guarantees that your sensitive plaintexts, salts, and private files never leave your machine. No servers, no tracking, pure client-side math.

---

## 🚀 Key Features

*   **⚡ Real-Time Cryptographic Engine:** Type text or paste inputs and watch your hashes compile instantly in real-time.
*   **🧂 Dynamic Salting:** Strengthen your output hashes against dictionary and rainbow table attacks by injecting custom user-defined salts.
*   **📁 Zero-Upload File Hashing (SHA-256):** Compute cryptographic signatures (checksums) of local files. Since it uses `crypto.subtle.digest`, even multi-gigabyte files are hashed instantly on your device without uploading a single byte to the web.
*   **🔍 Hash Integrity Comparison Matrix:** Seamlessly paste target hashes and get instant visual validation (✅ Match / ❌ Not Match) to verify software signatures or checksum credentials.
*   **🛡️ Multi-Algorithm Support:** Instantly toggle between standard hashing algorithms:
    *   `SHA-256` (Recommended for modern integrity and security checks)
    *   `SHA-512` (Maximum bits for enterprise security workloads)
    *   `SHA-1` (Provided for legacy checksum compatibility)
*   **📋 One-Click Clipboard Sync:** Fast clipboard operations to speed up developer workflows.

---

## 📊 Architecture & Data Flow

Below is a sequence diagram illustrating the pure client-side execution model of **HASHED // SECURE**:

```mermaid
sequenceDiagram
    autonumber
    actor User as User Interface (Browser)
    participant WC as Web Crypto API (SubtleCrypto)
    participant OS as Local File System
    
    rect rgb(25, 25, 40)
        Note over User, WC: Text Hashing Flow
        User->>User: Enter plaintext and optional salt string
        User->>WC: TextEncoder.encode(plaintext + salt)
        WC-->>User: Binary ArrayBuffer
        User->>WC: crypto.subtle.digest(Algorithm, ArrayBuffer)
        WC-->>User: Resulting hash Buffer
        User->>User: Convert Buffer to Hex String & render
    end

    rect rgb(30, 40, 30)
        Note over User, OS: Local File Hashing Flow
        User->>OS: Select local file (e.g. installer.iso)
        OS-->>User: File handle (Blob / File object)
        User->>User: Read file as ArrayBuffer in-memory
        User->>WC: crypto.subtle.digest("SHA-256", ArrayBuffer)
        WC-->>User: Resulting hash Buffer
        User->>User: Render secure file checksum
    end
```

---

## 🛠️ Tech Stack & Dependencies

*   **Framework:** [Next.js 16 (App Router)](https://nextjs.org) - Optimized hydration, Server-Ready Architecture, and Fast Refresh.
*   **View Library:** [React 19](https://react.dev) - Concurrent rendering, modern hooks, and state integration.
*   **Styling Engine:** [Tailwind CSS v4](https://tailwindcss.com) - Next-generation, high-performance styling engine utilizing PostCSS.
*   **Language:** [TypeScript 5](https://www.typescriptlang.org) - Strict typing, type-safe API bounds, and compilation safety.
*   **Cryptography:** [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) - Native browser crypto engine for secure, hardware-accelerated computation.

---

## 📂 Project Structure

```bash
hash-generator/
├── app/
│   ├── components/            # UI Modules (Modular Inputs, Outputs, and Checkers)
│   │   ├── CompareHash.jsx    # Hash comparison component
│   │   ├── FileHash.jsx       # Layout elements / File handling boilerplate
│   │   ├── HashInput.jsx      # Salt and text input controls
│   │   └── HashOutput.jsx     # Copy-ready outputs and clipboard triggers
│   ├── lib/
│   │   └── hash.jsx           # Core cryptographic Web Crypto wrappers
│   ├── globals.css            # Base Tailwind imports and variables
│   ├── layout.tsx             # Root layout and font configurations (Geist Sans/Mono)
│   └── page.tsx               # Main Dashboard view compiling features
├── public/                    # Static site assets and favicon indices
├── next.config.ts             # Next.js workspace configurations
├── tsconfig.json              # TypeScript compilation standards
└── package.json               # Package declarations and script commands
```

---

## ⚙️ Local Development Setup

To run this project locally, make sure you have [Node.js](https://nodejs.org) (v18.x or higher) installed.

### 1. Clone the repository
```bash
git clone https://github.com/zeee-codes/HASHED-SECURE.git
cd HASHED-SECURE
```

### 2. Install dependencies
```bash
npm install
```

### 3. Start the local development server
```bash
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser to view the application.

### 4. Build for Production
Create an optimized production build of the static resources and server-side components:
```bash
npm run build
npm run start
```

---

## 🔒 Security Statement

**HASHED // SECURE** uses **Web Crypto API** (`window.crypto.subtle`), which is a low-level cryptographic API provided natively by modern web browsers. 
- All calculations are performed on the main thread or worker threads of your browser.
- No network requests are made containing your passwords, salts, text inputs, or files.
- The site is fully functional offline. You can load the page, disconnect your internet, and continue hashing with complete confidence.

---

## 🤝 Contributing

Contributions are welcome! Please feel free to open issues or submit Pull Requests to enhance hashing capabilities, UI layouts, or general styling performance.

1. Fork the Project
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3. Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the Branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for more information.

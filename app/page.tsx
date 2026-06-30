"use client";

import { useState, useEffect, useRef } from "react";
import { 
  calculateTextHash, 
  calculateShannonEntropy, 
  calculateFileHash,
  calculateHMAC,
  derivePBKDF2Key
} from "./lib/hash";

// Define the algorithms metadata
const ALGO_METADATA: Record<string, { bits: number; status: "Secure" | "Deprecated" | "Broken"; style: string; note: string }> = {
  "MD5": { bits: 128, status: "Broken", style: "bg-red-500/10 text-red-400 border border-red-500/20", note: "Cryptographically broken — do not use for security" },
  "SHA-1": { bits: 160, status: "Deprecated", style: "bg-amber-500/10 text-amber-400 border border-amber-500/20", note: "SHAttered collision attack demonstrated in 2017" },
  "SHA-256": { bits: 256, status: "Secure", style: "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20", note: "Industry standard — recommended for modern software and TLS" },
  "SHA-384": { bits: 384, status: "Secure", style: "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20", note: "Strong — TLS 1.2, Suite B cryptography" },
  "SHA-512": { bits: 512, status: "Secure", style: "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20", note: "Very strong — optimized for 64-bit platforms" },
  "SHA-3": { bits: 256, status: "Secure", style: "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20", note: "Keccak design — standardized by NIST in 2015" }
};

export default function Home() {
  const [activeTab, setActiveTab] = useState("home");
  const [systemTime, setSystemTime] = useState("");

  // Live System Clock
  useEffect(() => {
    setSystemTime(new Date().toLocaleTimeString());
    const interval = setInterval(() => {
      setSystemTime(new Date().toLocaleTimeString());
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  // ----------------------------------------------------
  // TAB 1: HASH GENERATE STATE & HANDLERS
  // ----------------------------------------------------
  const [genInput, setGenInput] = useState("");
  const [genSalt, setGenSalt] = useState("");
  const [selectedAlgos, setSelectedAlgos] = useState<string[]>(["MD5", "SHA-1", "SHA-256", "SHA-512"]);
  const [genEncoding, setGenEncoding] = useState("hex");
  const [genTime, setGenTime] = useState("0.0ms");
  const [copiedStates, setCopiedStates] = useState<Record<string, boolean>>({});

  const toggleAlgoSelection = (algo: string) => {
    if (selectedAlgos.includes(algo)) {
      setSelectedAlgos(selectedAlgos.filter(a => a !== algo));
    } else {
      setSelectedAlgos([...selectedAlgos, algo]);
    }
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopiedStates(prev => ({ ...prev, [id]: true }));
      setTimeout(() => {
        setCopiedStates(prev => ({ ...prev, [id]: false }));
      }, 1500);
    });
  };

  // Live performance profiling
  const getHashResults = () => {
    if (!genInput) return [];
    const t0 = performance.now();
    const results = selectedAlgos.map(algo => {
      const hash = calculateTextHash(genInput, algo, genSalt, genEncoding);
      return { algo, hash };
    });
    const duration = (performance.now() - t0).toFixed(2);
    // Side effect inside render: we update compute time after state evaluations
    if (genTime !== `${duration}ms`) {
      setTimeout(() => setGenTime(`${duration}ms`), 0);
    }
    return results;
  };

  const hashResults = getHashResults();

  // ----------------------------------------------------
  // TAB 2: COMPARE / VERIFY STATE & HANDLERS
  // ----------------------------------------------------
  const [compareA, setCompareA] = useState("");
  const [compareB, setCompareB] = useState("");
  const [compareAlgo, setCompareAlgo] = useState("SHA-256");
  const [compareMode, setCompareMode] = useState("tt"); // tt = text vs text, th = text vs hash
  const [compareResult, setCompareResult] = useState<{
    performed: boolean;
    match: boolean;
    hashA: string;
    hashB: string;
    diffCount: number;
  } | null>(null);

  const runComparison = () => {
    if (!compareA || !compareB) return;
    
    const hA = calculateTextHash(compareA, compareAlgo, "", "hex");
    let hB = "";
    if (compareMode === "th") {
      hB = compareB.trim().toLowerCase().replace(/\s/g, "");
    } else {
      hB = calculateTextHash(compareB, compareAlgo, "", "hex");
    }

    const match = hA === hB;
    let diffs = 0;
    if (!match && compareMode === "tt") {
      // Calculate differing hex characters
      const len = Math.max(hA.length, hB.length);
      for (let i = 0; i < len; i++) {
        if (hA[i] !== hB[i]) diffs++;
      }
    }

    setCompareResult({
      performed: true,
      match,
      hashA: hA,
      hashB: hB,
      diffCount: diffs
    });
  };

  // Clear comparison outputs when inputs change
  useEffect(() => {
    setCompareResult(null);
  }, [compareA, compareB, compareAlgo, compareMode]);


  // ----------------------------------------------------
  // TAB 3: PASSWORD STRENGTH STATE & HANDLERS
  // ----------------------------------------------------
  const [passwordInput, setPasswordInput] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [pwAnalysis, setPwAnalysis] = useState<{
    entropy: number;
    length: number;
    charsetSize: number;
    score: number;
    level: string;
    colorClass: string;
    crackTime: string;
    crackColor: string;
    checks: { pass: boolean; label: string }[];
    hashes: { algo: string; hash: string; warning?: string }[];
    isCommon: boolean;
    isShort: boolean;
  } | null>(null);

  const generateSecurePassword = () => {
    const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{}";
    const arr = new Uint8Array(16);
    window.crypto.getRandomValues(arr);
    const generated = Array.from(arr).map(b => chars[b % chars.length]).join("");
    setPasswordInput(generated);
    setShowPassword(true);
  };

  useEffect(() => {
    if (!passwordInput) {
      setPwAnalysis(null);
      return;
    }

    const pw = passwordInput;
    const hasLower = /[a-z]/.test(pw);
    const hasUpper = /[A-Z]/.test(pw);
    const hasDigit = /\d/.test(pw);
    const hasSymbol = /[^a-zA-Z0-9]/.test(pw);
    const len8 = pw.length >= 8;
    const len12 = pw.length >= 12;
    const len16 = pw.length >= 16;

    const charsetSize = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDigit ? 10 : 0) + (hasSymbol ? 32 : 0) || 1;
    const entropy = Math.floor(pw.length * Math.log2(charsetSize));

    // Score based on character types and length thresholds
    const score = [len8, len12, hasLower && hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
    const levels = ["Critical Danger", "Very Weak", "Weak", "Fair", "Strong", "Very Strong"];
    const colors = [
      "text-red-500 bg-red-500/10",
      "text-red-500 bg-red-500/10",
      "text-red-400 bg-red-400/10",
      "text-amber-400 bg-amber-400/10",
      "text-emerald-400 bg-emerald-400/10",
      "text-cyan-400 bg-cyan-400/10"
    ];

    const currentLevel = levels[score];
    const currentColorClass = colors[score];

    // GPU Crack Time Calculations (Assuming 10 billion attempts/second)
    const gps = 1e10;
    const keyspace = Math.pow(charsetSize, pw.length);
    const sec = keyspace / 2 / gps;
    
    let crackTime = "";
    let crackColor = "text-emerald-400";

    if (sec < 0.001) {
      crackTime = "Instant";
      crackColor = "text-red-400";
    } else if (sec < 1) {
      crackTime = "< 1 second";
      crackColor = "text-red-400";
    } else if (sec < 60) {
      crackTime = `${Math.round(sec)} seconds`;
      crackColor = "text-red-400";
    } else if (sec < 3600) {
      crackTime = `${Math.round(sec / 60)} minutes`;
      crackColor = "text-amber-400";
    } else if (sec < 86400) {
      crackTime = `${Math.round(sec / 3600)} hours`;
      crackColor = "text-amber-400";
    } else if (sec < 2.628e6) {
      crackTime = `${Math.round(sec / 86400)} days`;
      crackColor = "text-amber-400";
    } else if (sec < 3.154e7) {
      crackTime = `${Math.round(sec / 2.628e6)} months`;
      crackColor = "text-amber-400";
    } else if (sec < 3.154e9) {
      crackTime = `${Math.round(sec / 3.154e7)} years`;
      crackColor = "text-emerald-400";
    } else if (sec < 3.154e11) {
      crackTime = `${Math.round(sec / 3.154e9)} centuries`;
      crackColor = "text-cyan-400";
    } else {
      crackTime = "Eons";
      crackColor = "text-cyan-400";
    }

    const checks = [
      { pass: len8, label: "At least 8 characters" },
      { pass: len12, label: "At least 12 characters" },
      { pass: len16, label: "At least 16 characters" },
      { pass: hasLower, label: "Lowercase letters (a–z)" },
      { pass: hasUpper, label: "Uppercase letters (A–Z)" },
      { pass: hasDigit, label: "Numbers (0–9)" },
      { pass: hasSymbol, label: "Special characters (!@#...)" },
      { pass: entropy >= 60, label: "Entropy ≥ 60 bits" }
    ];

    const commonPasswords = ["password", "123456", "qwerty", "admin", "letmein", "abc123", "password123", "iloveyou", "welcome", "monkey"];
    const isCommon = commonPasswords.includes(pw.toLowerCase());
    const isShort = pw.length < 6;

    const hashes = [
      { algo: "MD5", hash: calculateTextHash(pw, "MD5", "", "hex"), warning: "⚠ Highly vulnerable to lookup tables" },
      { algo: "SHA-256", hash: calculateTextHash(pw, "SHA-256", "", "hex") },
      { algo: "SHA-512", hash: calculateTextHash(pw, "SHA-512", "", "hex") }
    ];

    setPwAnalysis({
      entropy,
      length: pw.length,
      charsetSize,
      score,
      level: currentLevel,
      colorClass: currentColorClass,
      crackTime,
      crackColor,
      checks,
      hashes,
      isCommon,
      isShort
    });
  }, [passwordInput]);

  // ----------------------------------------------------
  // TAB 4: FILE HASH STATE & HANDLERS
  // ----------------------------------------------------
  const [dragActive, setDragActive] = useState(false);
  const [fileToHash, setFileToHash] = useState<File | null>(null);
  const [fileHashing, setFileHashing] = useState(false);
  const [fileHashes, setFileHashes] = useState<Record<string, string> | null>(null);
  const [fileComputeTime, setFileComputeTime] = useState("");
  const [expectedFileHash, setExpectedFileHash] = useState("");
  const [verifyFileAlgo, setVerifyFileAlgo] = useState("SHA-256");
  const [fileVerifyResult, setFileVerifyResult] = useState<boolean | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      processFile(e.dataTransfer.files[0]);
    }
  };

  const selectFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      processFile(e.target.files[0]);
    }
  };

  const processFile = async (file: File) => {
    setFileToHash(file);
    setFileHashing(true);
    setFileHashes(null);
    setFileVerifyResult(null);

    const t0 = performance.now();
    try {
      const md5 = await calculateFileHash(file, "MD5");
      const sha1 = await calculateFileHash(file, "SHA-1");
      const sha256 = await calculateFileHash(file, "SHA-256");
      const sha512 = await calculateFileHash(file, "SHA-512");
      
      setFileHashes({
        "MD5": md5,
        "SHA-1": sha1,
        "SHA-256": sha256,
        "SHA-512": sha512
      });
      const ms = (performance.now() - t0).toFixed(1);
      setFileComputeTime(`${ms}ms`);
    } catch (err) {
      console.error("File hashing error:", err);
    } finally {
      setFileHashing(false);
    }
  };

  const verifyFileIntegrity = () => {
    if (!fileHashes) return;
    const actual = fileHashes[verifyFileAlgo] || "";
    const expected = expectedFileHash.trim().toLowerCase().replace(/\s/g, "");
    if (!expected) return;
    setFileVerifyResult(actual === expected);
  };

  // ----------------------------------------------------
  // TAB 5: HMAC STATE & HANDLERS
  // ----------------------------------------------------
  const [hmacInput, setHmacInput] = useState("");
  const [hmacKey, setHmacKey] = useState("");
  const [hmacAlgo, setHmacAlgo] = useState("SHA-256");
  const [hmacEncoding, setHmacEncoding] = useState("hex");
  const [hmacKeyIsHex, setHmacKeyIsHex] = useState(false);
  const [showHmacKey, setShowHmacKey] = useState(false);
  const [hmacTime, setHmacTime] = useState("");
  const [hmacSignature, setHmacSignature] = useState("");

  const runHMAC = () => {
    if (!hmacInput || !hmacKey) {
      setHmacSignature("");
      return;
    }
    const t0 = performance.now();
    try {
      const sig = calculateHMAC(hmacInput, hmacKey, hmacAlgo, hmacKeyIsHex, hmacEncoding);
      setHmacSignature(sig);
      const ms = (performance.now() - t0).toFixed(2);
      setHmacTime(`${ms}ms`);
    } catch (err) {
      console.error(err);
      setHmacSignature("Error generating HMAC. Ensure Hex key is valid.");
    }
  };

  useEffect(() => {
    runHMAC();
  }, [hmacInput, hmacKey, hmacAlgo, hmacEncoding, hmacKeyIsHex]);

  // ----------------------------------------------------
  // TAB 6: PBKDF2 STATE & HANDLERS
  // ----------------------------------------------------
  const [kdfPassphrase, setKdfPassphrase] = useState("");
  const [kdfSalt, setKdfSalt] = useState("");
  const [kdfIterations, setKdfIterations] = useState(100000);
  const [kdfKeySize, setKdfKeySize] = useState(256);
  const [kdfAlgo, setKdfAlgo] = useState("SHA-256");
  const [showKdfPassphrase, setShowKdfPassphrase] = useState(false);
  const [kdfDerivedKey, setKdfDerivedKey] = useState("");
  const [kdfTime, setKdfTime] = useState("");

  const runKDF = () => {
    if (!kdfPassphrase || !kdfSalt) {
      setKdfDerivedKey("");
      return;
    }
    const t0 = performance.now();
    try {
      const key = derivePBKDF2Key(kdfPassphrase, kdfSalt, kdfIterations, kdfKeySize, kdfAlgo);
      setKdfDerivedKey(key);
      const ms = (performance.now() - t0).toFixed(1);
      setKdfTime(`${ms}ms`);
    } catch (err) {
      console.error(err);
      setKdfDerivedKey("Error deriving PBKDF2 key.");
    }
  };

  useEffect(() => {
    runKDF();
  }, [kdfPassphrase, kdfSalt, kdfIterations, kdfKeySize, kdfAlgo]);

  return (
    <div className="flex flex-col min-h-screen bg-bg-darker text-slate-100 font-sans selection:bg-neon-green selection:text-bg-darker">
      
      {/* GLOWING AMBIENT BACKGROUNDS */}
      <div className="absolute top-0 left-1/4 w-[500px] h-[500px] bg-neon-green/5 blur-[150px] pointer-events-none rounded-full" />
      <div className="absolute bottom-10 right-1/4 w-[400px] h-[400px] bg-neon-blue/5 blur-[130px] pointer-events-none rounded-full" />

      {/* TOPBAR */}
      <header className="relative flex items-center justify-between px-6 py-3 bg-bg-dark/80 backdrop-blur-md border-b border-border-color z-20">
        <div className="flex items-center gap-3">
          <div className="relative flex items-center gap-2 font-mono font-extrabold text-lg text-neon-green tracking-wider uppercase">
            <span className="w-2.5 h-2.5 bg-neon-green rounded-full animate-cyber-pulse" />
            HashCraft
          </div>
          <span className="hidden md:inline text-xs text-text-muted border-l border-slate-800 pl-3">
            Information Security — Advanced Toolkit
          </span>
        </div>
        <div className="flex items-center gap-3 text-[11px] font-mono">
          <span className="bg-slate-900 border border-border-color text-text-muted px-2.5 py-1 rounded-full">
            Web Crypto API
          </span>
          <span className="bg-slate-900 border border-border-color text-text-muted px-2.5 py-1 rounded-full">
            CryptoJS 4.2
          </span>
          <span className="hidden sm:inline-block bg-slate-900 border border-border-color text-neon-green px-2.5 py-1 rounded-full min-w-[90px] text-center">
            {systemTime || "Connecting..."}
          </span>
        </div>
      </header>

      {/* MAIN CONTAINER */}
      <div className="flex flex-1 overflow-hidden relative z-10">
        
        {/* SIDEBAR NAVIGATION */}
        <aside className="w-64 bg-bg-dark/40 border-r border-border-color flex-shrink-0 flex flex-col justify-between overflow-y-auto hidden md:flex">
          <div className="p-4 space-y-1">
            <div className="px-3 mb-3 text-[10px] uppercase font-mono tracking-widest text-text-dim font-bold">
              Navigation
            </div>
            {[
              { id: "home", label: "Dashboard Home", icon: "⌂" },
              { id: "gen", label: "Hash Generator", icon: "#" },
              { id: "hmac", label: "HMAC Signer", icon: "🔑" },
              { id: "kdf", label: "Key Derivation", icon: "⚙" },
              { id: "cmp", label: "Compare / Verify", icon: "≡" },
              { id: "pw", label: "Password Strength", icon: "🛡" },
              { id: "file", label: "File Cryptography", icon: "◫" },
              { id: "info", label: "Algorithm Library", icon: "ℹ" }
            ].map(item => (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-mono rounded-lg transition-all duration-150 ${
                  activeTab === item.id
                    ? "bg-neon-green/10 text-neon-green border-l-2 border-neon-green font-bold pl-4"
                    : "text-text-muted hover:text-slate-100 hover:bg-bg-card-hover/40 border-l-2 border-transparent"
                }`}
              >
                <span className="text-base">{item.icon}</span>
                {item.label}
              </button>
            ))}
          </div>
          
          <div className="p-4 border-t border-border-color bg-bg-darker/60">
            <div className="text-[10px] font-mono text-text-dim leading-relaxed">
              SECURITY STATUS: <span className="text-neon-green">OFFLINE CAPABLE</span>
              <p className="mt-1">All algorithms run entirely client-side. Zero packet transmissions containing secure strings.</p>
            </div>
          </div>
        </aside>

        {/* WORKSPACE CONTENT AREA */}
        <main className="flex-1 overflow-y-auto p-4 lg:p-8">
          
          {/* MOBILE NAVIGATION TAB SELECTOR */}
          <div className="md:hidden flex overflow-x-auto gap-2 pb-4 mb-2 border-b border-border-color scrollbar-thin">
            {[
              { id: "home", label: "Home" },
              { id: "gen", label: "Generate" },
              { id: "hmac", label: "HMAC" },
              { id: "kdf", label: "PBKDF2" },
              { id: "cmp", label: "Compare" },
              { id: "pw", label: "Passwords" },
              { id: "file", label: "Files" },
              { id: "info", label: "Library" }
            ].map(item => (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`px-3 py-1.5 rounded-full font-mono text-xs whitespace-nowrap transition-all ${
                  activeTab === item.id
                    ? "bg-neon-green text-bg-darker font-bold"
                    : "bg-bg-card border border-border-color text-text-muted hover:text-slate-200"
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="max-w-6xl mx-auto space-y-6">
            
            {/* ---------------------------------------------------- */}
            {/* PANEL: HOME */}
            {/* ---------------------------------------------------- */}
            {activeTab === "home" && (
              <div className="space-y-6 animate-fade-in">
                <div className="border border-border-color bg-bg-card/30 p-6 rounded-2xl relative overflow-hidden backdrop-blur-md">
                  <div className="absolute top-0 right-0 p-8 text-7xl opacity-5 pointer-events-none font-mono">
                    H//S
                  </div>
                  <h1 className="text-3xl font-extrabold text-neon-green tracking-tight font-mono mb-2">
                    HASHCRAFT
                  </h1>
                  <p className="text-text-muted text-sm max-w-2xl leading-relaxed">
                    Welcome to the Next-Gen Cryptographic Checksum and Information Security Suite. HashCraft delivers lightning-fast, sandboxed client-side cryptographic hashing, password evaluation, and file signature operations.
                  </p>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-7 gap-4">
                  {[
                    { id: "gen", title: "Hash Generator", icon: "🔐", desc: "MD5, SHA-1, SHA-2, SHA-3", color: "hover:border-neon-green/50" },
                    { id: "hmac", title: "HMAC Signer", icon: "🔑", desc: "Keyed hash signatures", color: "hover:border-neon-green/50" },
                    { id: "kdf", title: "Key Derivation", icon: "⚙", desc: "PBKDF2 keys", color: "hover:border-neon-blue/50" },
                    { id: "cmp", title: "Compare / Verify", icon: "🔍", desc: "Dual checksum matches", color: "hover:border-neon-blue/50" },
                    { id: "pw", title: "Password Strength", icon: "🛡", desc: "Entropy & GPU benchmarks", color: "hover:border-neon-purple/50" },
                    { id: "file", title: "File Hashing", icon: "📁", desc: "Web-crypto signatures", color: "hover:border-neon-cyan/50" },
                    { id: "info", title: "Algorithm Library", icon: "📖", desc: "Standard references", color: "hover:border-neon-amber/50" }
                  ].map(card => (
                    <button
                      key={card.id}
                      onClick={() => setActiveTab(card.id)}
                      className={`flex flex-col items-center justify-between text-center p-5 bg-bg-card/40 border border-border-color rounded-2xl transition-all duration-200 hover:-translate-y-1 hover:bg-bg-card-hover/40 cursor-pointer ${card.color}`}
                    >
                      <span className="text-3xl mb-3">{card.icon}</span>
                      <div>
                        <div className="font-mono text-sm font-bold text-slate-100 mb-1">{card.title}</div>
                        <div className="text-[10px] text-text-muted leading-tight">{card.desc}</div>
                      </div>
                    </button>
                  ))}
                </div>

                <div className="p-4 bg-neon-blue/5 border border-neon-blue/20 rounded-xl text-xs text-neon-blue font-mono flex items-start gap-3">
                  <span className="text-lg">⚙</span>
                  <p className="leading-relaxed">
                    <strong>Zero-Packet Leak Architecture:</strong> Every operation operates in-memory. Hashing is carried out using client CPU pipelines without network API relays, shielding sensitive inputs from interception.
                  </p>
                </div>
              </div>
            )}

            {/* ---------------------------------------------------- */}
            {/* PANEL: HASH GENERATE */}
            {/* ---------------------------------------------------- */}
            {activeTab === "gen" && (
              <div className="space-y-6 animate-fade-in">
                <div className="bg-bg-card/40 border border-border-color rounded-2xl p-6 backdrop-blur-md">
                  <div className="flex items-center gap-2 mb-4 font-mono text-xs font-bold text-text-muted tracking-wider uppercase">
                    <span className="w-1.5 h-1.5 rounded-full bg-neon-green" />
                    Input Configuration
                  </div>

                  <div className="space-y-4">
                    <div>
                      <label className="block text-xs uppercase font-mono text-text-dim mb-1">Plaintext Input</label>
                      <textarea
                        value={genInput}
                        onChange={(e) => setGenInput(e.target.value)}
                        placeholder="Enter text or paste raw strings here..."
                        rows={4}
                        className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-green focus:outline-none p-3 rounded-xl font-mono text-sm transition-colors resize-y"
                      />
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Salt String (Optional)</label>
                        <input
                          type="text"
                          value={genSalt}
                          onChange={(e) => setGenSalt(e.target.value)}
                          placeholder="Inject salt suffix..."
                          className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-green focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                        />
                      </div>
                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Output Encoding Format</label>
                        <select
                          value={genEncoding}
                          onChange={(e) => setGenEncoding(e.target.value)}
                          className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-green focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                        >
                          <option value="hex">Hexadecimal (lowercase)</option>
                          <option value="up">HEX UPPERCASE</option>
                          <option value="b64">Base64 Encoding</option>
                        </select>
                      </div>
                    </div>

                    <div>
                      <label className="block text-xs uppercase font-mono text-text-dim mb-2">Hashing Engines Selection</label>
                      <div className="flex flex-wrap gap-2">
                        {Object.keys(ALGO_METADATA).map(algo => (
                          <button
                            key={algo}
                            onClick={() => toggleAlgoSelection(algo)}
                            className={`px-3 py-1 rounded-full font-mono text-xs transition-all ${
                              selectedAlgos.includes(algo)
                                ? "bg-neon-green text-bg-darker font-bold border border-neon-green"
                                : "bg-bg-darker border border-border-color text-text-muted hover:border-text-muted"
                            }`}
                          >
                            {algo === "SHA-3" ? "SHA-3-256" : algo}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="flex justify-end gap-2 pt-2">
                      <button
                        onClick={() => { setGenInput(""); setGenSalt(""); }}
                        className="px-4 py-2 bg-bg-darker border border-border-color hover:border-red-500/40 text-text-muted hover:text-red-400 font-mono text-xs rounded-lg transition-all"
                      >
                        Reset Config
                      </button>
                    </div>
                  </div>
                </div>

                {/* TEXT PROFILE STATS GRID */}
                {genInput && (
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-green">{genInput.length}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Characters</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-blue">
                        {new TextEncoder().encode(genInput).length}
                      </div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Bytes (UTF-8)</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-amber">
                        {(calculateShannonEntropy(genInput) * genInput.length / 8).toFixed(2)} B
                      </div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Shannon Entropy</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-slate-100">{genTime}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Compile Delay</div>
                    </div>
                  </div>
                )}

                {/* HASH COMPILATION CAROUSEL / GRID */}
                {genInput ? (
                  <div className="space-y-3">
                    {hashResults.map(({ algo, hash }) => (
                      <div key={algo} className="bg-bg-card/30 border border-border-color hover:border-border-color-hover rounded-xl p-4 transition-all duration-150">
                        <div className="flex items-center justify-between mb-2">
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-bold text-sm text-slate-100">
                              {algo === "SHA-3" ? "SHA-3-256" : algo}
                            </span>
                            <span className="text-[10px] font-mono text-text-dim">
                              · {ALGO_METADATA[algo]?.bits} bits
                            </span>
                          </div>
                          <span className={`text-[9px] font-mono px-2 py-0.5 rounded-full ${ALGO_METADATA[algo]?.style}`}>
                            {ALGO_METADATA[algo]?.status}
                          </span>
                        </div>

                        <div className="mono-output p-3 rounded-lg text-xs leading-relaxed break-all select-all selection:bg-neon-green/30 selection:text-white">
                          {hash}
                        </div>

                        <div className="flex items-center justify-between mt-3 text-[10px] font-mono">
                          <span className="text-text-dim italic">
                            {ALGO_METADATA[algo]?.note}
                          </span>
                          <button
                            onClick={() => copyToClipboard(hash, algo)}
                            className={`px-3 py-1 rounded border transition-all ${
                              copiedStates[algo]
                                ? "bg-neon-green/10 text-neon-green border-neon-green/30"
                                : "bg-bg-dark border-border-color hover:border-neon-green text-text-muted hover:text-neon-green"
                            }`}
                          >
                            {copiedStates[algo] ? "Copied ✓" : "Copy Signature"}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-center py-16 border border-dashed border-border-color rounded-2xl text-text-dim font-mono text-sm">
                    Enter text configuration details above to trigger instant compiler hashing outputs.
                  </div>
                )}
              </div>
            )}

            {/* ---------------------------------------------------- */}
            {/* PANEL: HMAC SIGNER */}
            {/* ---------------------------------------------------- */}
            {activeTab === "hmac" && (
              <div className="space-y-6 animate-fade-in">
                <div className="bg-bg-card/40 border border-border-color rounded-2xl p-6 backdrop-blur-md">
                  <div className="flex items-center gap-2 mb-4 font-mono text-xs font-bold text-neon-green tracking-wider uppercase">
                    <span className="w-1.5 h-1.5 rounded-full bg-neon-green" />
                    HMAC Input Configuration
                  </div>

                  <div className="space-y-4">
                    <div>
                      <label className="block text-xs uppercase font-mono text-text-dim mb-1">Message Payload (Text)</label>
                      <textarea
                        value={hmacInput}
                        onChange={(e) => setHmacInput(e.target.value)}
                        placeholder="Enter the payload message to sign..."
                        rows={4}
                        className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-green focus:outline-none p-3 rounded-xl font-mono text-sm transition-colors resize-y"
                      />
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Secret Cryptographic Key</label>
                        <div className="flex gap-2">
                          <input
                            type={showHmacKey ? "text" : "password"}
                            value={hmacKey}
                            onChange={(e) => setHmacKey(e.target.value)}
                            placeholder="Enter HMAC key..."
                            className="flex-1 bg-bg-darker/60 border border-border-color focus:border-neon-green focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                          />
                          <button
                            onClick={() => setShowHmacKey(!showHmacKey)}
                            className="px-3 border border-border-color hover:border-neon-green font-mono text-xs rounded-lg text-text-muted hover:text-slate-100 transition-colors"
                          >
                            {showHmacKey ? "Hide" : "Show"}
                          </button>
                        </div>
                      </div>

                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Key Format Interpretation</label>
                        <div className="flex gap-4 py-2 font-mono text-xs">
                          <label className="flex items-center gap-2 cursor-pointer text-text-muted hover:text-slate-200">
                            <input
                              type="radio"
                              checked={!hmacKeyIsHex}
                              onChange={() => setHmacKeyIsHex(false)}
                              className="accent-neon-green"
                            />
                            UTF-8 Plaintext
                          </label>
                          <label className="flex items-center gap-2 cursor-pointer text-text-muted hover:text-slate-200">
                            <input
                              type="radio"
                              checked={hmacKeyIsHex}
                              onChange={() => setHmacKeyIsHex(true)}
                              className="accent-neon-green"
                            />
                            Hexadecimal String
                          </label>
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Sign Hashing Engine</label>
                        <select
                          value={hmacAlgo}
                          onChange={(e) => setHmacAlgo(e.target.value)}
                          className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-green focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                        >
                          <option>SHA-256</option>
                          <option>SHA-512</option>
                          <option>SHA-384</option>
                          <option>SHA-1</option>
                          <option>MD5</option>
                        </select>
                      </div>

                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Output Signature Encoding</label>
                        <select
                          value={hmacEncoding}
                          onChange={(e) => setHmacEncoding(e.target.value)}
                          className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-green focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                        >
                          <option value="hex">Hexadecimal (lowercase)</option>
                          <option value="up">HEX UPPERCASE</option>
                          <option value="b64">Base64 Signature</option>
                        </select>
                      </div>
                    </div>

                    <div className="flex justify-end gap-2 pt-2">
                      <button
                        onClick={() => { setHmacInput(""); setHmacKey(""); }}
                        className="px-4 py-2 bg-bg-darker border border-border-color hover:border-red-500/40 text-text-muted hover:text-red-400 font-mono text-xs rounded-lg transition-all"
                      >
                        Reset fields
                      </button>
                    </div>
                  </div>
                </div>

                {hmacInput && hmacKey && (
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-green">{hmacInput.length}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Msg Characters</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-blue">{hmacKey.length}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Key Length</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-amber">{hmacAlgo}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">PR Hash Engine</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-slate-100">{hmacTime}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Sign Delay</div>
                    </div>
                  </div>
                )}

                {hmacSignature ? (
                  <div className="bg-bg-card/30 border border-border-color rounded-xl p-4 transition-all duration-150">
                    <div className="flex items-center justify-between mb-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold text-sm text-slate-100">
                          HMAC-{hmacAlgo} Signature
                        </span>
                      </div>
                    </div>

                    <div className="mono-output p-3 rounded-lg text-xs leading-relaxed break-all select-all selection:bg-neon-green/30 selection:text-white">
                      {hmacSignature}
                    </div>

                    <div className="flex items-center justify-between mt-3 text-[10px] font-mono">
                      <span className="text-text-dim italic">
                        Provides message authenticity and integrity check.
                      </span>
                      <button
                        onClick={() => copyToClipboard(hmacSignature, "hmac-sig")}
                        className={`px-3 py-1 rounded border transition-all ${
                          copiedStates["hmac-sig"]
                            ? "bg-neon-green/10 text-neon-green border-neon-green/30"
                            : "bg-bg-dark border-border-color hover:border-neon-green text-text-muted hover:text-neon-green"
                        }`}
                      >
                        {copiedStates["hmac-sig"] ? "Copied ✓" : "Copy Signature"}
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="text-center py-16 border border-dashed border-border-color rounded-2xl text-text-dim font-mono text-sm">
                    Enter message payload and a cryptographic key to compile your HMAC signature.
                  </div>
                )}

                <div className="p-4 bg-neon-blue/5 border border-neon-blue/20 rounded-xl text-xs text-neon-blue font-mono flex items-start gap-3">
                  <span className="text-lg">⚙</span>
                  <p className="leading-relaxed">
                    <strong>HMAC Concept:</strong> A Hash-based Message Authentication Code uses a secret key combined with a hash algorithm to verify both data integrity and authenticity. It prevents length-extension attacks that bare hash functions are vulnerable to.
                  </p>
                </div>
              </div>
            )}

            {/* ---------------------------------------------------- */}
            {/* PANEL: KEY DERIVATION (PBKDF2) */}
            {/* ---------------------------------------------------- */}
            {activeTab === "kdf" && (
              <div className="space-y-6 animate-fade-in">
                <div className="bg-bg-card/40 border border-border-color rounded-2xl p-6 backdrop-blur-md">
                  <div className="flex items-center gap-2 mb-4 font-mono text-xs font-bold text-neon-blue tracking-wider uppercase">
                    <span className="w-1.5 h-1.5 rounded-full bg-neon-blue" />
                    PBKDF2 Key Derivation Configuration
                  </div>

                  <div className="space-y-4">
                    <div>
                      <label className="block text-xs uppercase font-mono text-text-dim mb-1">Passphrase / Master Password</label>
                      <div className="flex gap-2">
                        <input
                          type={showKdfPassphrase ? "text" : "password"}
                          value={kdfPassphrase}
                          onChange={(e) => setKdfPassphrase(e.target.value)}
                          placeholder="Enter strong passphrase..."
                          className="flex-1 bg-bg-darker/60 border border-border-color focus:border-neon-blue focus:outline-none px-3 py-2.5 rounded-lg font-mono text-sm transition-colors"
                        />
                        <button
                          onClick={() => setShowKdfPassphrase(!showKdfPassphrase)}
                          className="px-3 border border-border-color hover:border-neon-blue font-mono text-xs rounded-lg text-text-muted hover:text-slate-100 transition-colors"
                        >
                          {showKdfPassphrase ? "Hide" : "Show"}
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Salt Suffix</label>
                        <div className="flex gap-2">
                          <input
                            type="text"
                            value={kdfSalt}
                            onChange={(e) => setKdfSalt(e.target.value)}
                            placeholder="Unique salt (e.g. email or random)..."
                            className="flex-1 bg-bg-darker/60 border border-border-color focus:border-neon-blue focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                          />
                          <button
                            onClick={() => {
                              const arr = new Uint8Array(12);
                              window.crypto.getRandomValues(arr);
                              setKdfSalt(Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join(''));
                            }}
                            className="px-3 border border-border-color hover:border-neon-blue font-mono text-xs rounded-lg text-text-muted hover:text-slate-100 transition-colors"
                          >
                            Generate Salt
                          </button>
                        </div>
                      </div>

                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Iteration Count</label>
                        <input
                          type="number"
                          value={kdfIterations}
                          onChange={(e) => setKdfIterations(Math.max(1, parseInt(e.target.value) || 1))}
                          className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-blue focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                        />
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Pseudorandom Function (PRF)</label>
                        <select
                          value={kdfAlgo}
                          onChange={(e) => setKdfAlgo(e.target.value)}
                          className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-blue focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                        >
                          <option>SHA-256</option>
                          <option>SHA-512</option>
                          <option>SHA-1</option>
                        </select>
                      </div>

                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Derived Key Size</label>
                        <select
                          value={kdfKeySize}
                          onChange={(e) => setKdfKeySize(parseInt(e.target.value))}
                          className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-blue focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                        >
                          <option value={128}>128 bits (AES-128)</option>
                          <option value={256}>256 bits (AES-256 / recommended)</option>
                          <option value={512}>512 bits</option>
                        </select>
                      </div>
                    </div>

                    <div className="flex justify-end gap-2 pt-2">
                      <button
                        onClick={() => { setKdfPassphrase(""); setKdfSalt(""); setKdfIterations(100000); }}
                        className="px-4 py-2 bg-bg-darker border border-border-color hover:border-red-500/40 text-text-muted hover:text-red-400 font-mono text-xs rounded-lg transition-all"
                      >
                        Reset fields
                      </button>
                    </div>
                  </div>
                </div>

                {kdfPassphrase && kdfSalt && (
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-blue">{kdfKeySize} bits</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Derived Key Size</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-purple">{kdfIterations.toLocaleString()}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Iterations</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-amber">{kdfAlgo}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Underlying PRF</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-slate-100">{kdfTime}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Derive delay</div>
                    </div>
                  </div>
                )}

                {kdfDerivedKey ? (
                  <div className="bg-bg-card/30 border border-border-color rounded-xl p-4 transition-all duration-150">
                    <div className="flex items-center justify-between mb-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold text-sm text-slate-100">
                          Derived Derived Key (Hexadecimal)
                        </span>
                      </div>
                    </div>

                    <div className="mono-output p-3 rounded-lg text-xs leading-relaxed break-all select-all selection:bg-neon-blue/30 selection:text-white">
                      {kdfDerivedKey}
                    </div>

                    <div className="flex items-center justify-between mt-3 text-[10px] font-mono">
                      <span className="text-text-dim italic">
                        PBKDF2 derived keys are suitable for password encryption and key exchange.
                      </span>
                      <button
                        onClick={() => copyToClipboard(kdfDerivedKey, "kdf-key")}
                        className={`px-3 py-1 rounded border transition-all ${
                          copiedStates["kdf-key"]
                            ? "bg-neon-blue/10 text-neon-blue border-neon-blue/30"
                            : "bg-bg-dark border-border-color hover:border-neon-blue text-text-muted hover:text-neon-blue"
                        }`}
                      >
                        {copiedStates["kdf-key"] ? "Copied ✓" : "Copy Key"}
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="text-center py-16 border border-dashed border-border-color rounded-2xl text-text-dim font-mono text-sm">
                    Enter passphrase and salt to derive a cryptographic key using slow PBKDF2 function.
                  </div>
                )}

                <div className="p-4 bg-neon-amber/5 border border-neon-amber/20 rounded-xl text-xs text-neon-amber font-mono flex items-start gap-3">
                  <span className="text-lg">⚠️</span>
                  <p className="leading-relaxed">
                    <strong>Slow Hashing Recommendation:</strong> PBKDF2 makes password brute-forcing computationally expensive by running the hashing function repeatedly (iterations). Modern standards recommend at least 100,000 iterations for SHA-256.
                  </p>
                </div>
              </div>
            )}

            {/* ---------------------------------------------------- */}
            {/* PANEL: COMPARE / VERIFY */}
            {/* ---------------------------------------------------- */}
            {activeTab === "cmp" && (
              <div className="space-y-6 animate-fade-in">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="bg-bg-card/40 border border-border-color p-5 rounded-2xl">
                    <div className="flex items-center gap-2 mb-3 font-mono text-xs font-bold text-neon-blue uppercase">
                      <span className="w-1.5 h-1.5 rounded-full bg-neon-blue" />
                      Payload Element A
                    </div>
                    <textarea
                      value={compareA}
                      onChange={(e) => setCompareA(e.target.value)}
                      placeholder="Paste primary string or text file contents here..."
                      rows={5}
                      className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-blue focus:outline-none p-3 rounded-xl font-mono text-sm resize-none"
                    />
                  </div>

                  <div className="bg-bg-card/40 border border-border-color p-5 rounded-2xl">
                    <div className="flex items-center gap-2 mb-3 font-mono text-xs font-bold text-neon-purple uppercase">
                      <span className="w-1.5 h-1.5 rounded-full bg-neon-purple" />
                      Payload Element B
                    </div>
                    <textarea
                      value={compareB}
                      onChange={(e) => setCompareB(e.target.value)}
                      placeholder={compareMode === "th" ? "Paste expected comparison hexadecimal hash..." : "Paste secondary comparison text here..."}
                      rows={5}
                      className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-purple focus:outline-none p-3 rounded-xl font-mono text-sm resize-none"
                    />
                  </div>
                </div>

                <div className="bg-bg-card/40 border border-border-color p-5 rounded-2xl">
                  <div className="flex flex-wrap gap-4 items-end justify-between">
                    <div className="flex flex-wrap gap-4">
                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Target Hashing Method</label>
                        <select
                          value={compareAlgo}
                          onChange={(e) => setCompareAlgo(e.target.value)}
                          className="bg-bg-darker border border-border-color focus:border-neon-blue focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors min-w-[120px]"
                        >
                          <option>MD5</option>
                          <option>SHA-1</option>
                          <option>SHA-256</option>
                          <option>SHA-384</option>
                          <option>SHA-512</option>
                          <option>SHA-3</option>
                        </select>
                      </div>

                      <div>
                        <label className="block text-xs uppercase font-mono text-text-dim mb-1">Comparison Mode</label>
                        <select
                          value={compareMode}
                          onChange={(e) => setCompareMode(e.target.value)}
                          className="bg-bg-darker border border-border-color focus:border-neon-blue focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors min-w-[200px]"
                        >
                          <option value="tt">Text vs Text (Hash & Compare)</option>
                          <option value="th">Text vs Known Hash (Direct Verification)</option>
                        </select>
                      </div>
                    </div>

                    <button
                      onClick={runComparison}
                      disabled={!compareA || !compareB}
                      className={`px-6 py-2.5 font-mono text-xs font-bold rounded-lg transition-all ${
                        compareA && compareB
                          ? "bg-neon-blue hover:bg-neon-blue/80 text-bg-darker shadow-lg shadow-neon-blue/10 active:scale-95 cursor-pointer"
                          : "bg-bg-darker border border-border-color text-text-dim cursor-not-allowed"
                      }`}
                    >
                      Compare Matrix →
                    </button>
                  </div>

                  {/* RESULTS PANEL */}
                  {compareResult && compareResult.performed && (
                    <div className="mt-6 space-y-4 animate-fade-in">
                      <div className="h-px bg-border-color" />
                      
                      <div className="grid grid-cols-1 gap-3">
                        <div>
                          <div className="text-[10px] font-mono text-neon-blue mb-1 uppercase">Calculated Hash (Payload A)</div>
                          <div className="mono-output p-3 rounded-lg text-xs break-all select-all">
                            {compareResult.hashA}
                          </div>
                        </div>

                        {compareMode === "tt" && (
                          <div>
                            <div className="text-[10px] font-mono text-neon-purple mb-1 uppercase">Calculated Hash (Payload B)</div>
                            <div className="mono-output p-3 rounded-lg text-xs break-all select-all">
                              {compareResult.hashB}
                            </div>
                          </div>
                        )}
                      </div>

                      <div className={`p-4 rounded-xl flex items-center justify-center gap-3 border font-mono ${
                        compareResult.match
                          ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                          : "bg-red-500/10 border-red-500/30 text-red-400"
                      }`}>
                        <span className="text-lg font-extrabold">{compareResult.match ? "✓" : "✗"}</span>
                        <div className="text-xs">
                          {compareResult.match
                            ? "INTEGRITY MATCH CONFIRMED: Cryptographic check matches precisely."
                            : "INTEGRITY WARNING: Mismatch detected! Hexadecimal hashes diverge."}
                        </div>
                      </div>

                      {!compareResult.match && compareMode === "tt" && (
                        <div className="text-[10px] font-mono text-text-dim text-center">
                          Character Divergence: <span className="text-red-400 font-bold">{compareResult.diffCount}</span> differing hex slots detected out of {compareResult.hashA.length} bits matrix.
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* ---------------------------------------------------- */}
            {/* PANEL: PASSWORD STRENGTH */}
            {/* ---------------------------------------------------- */}
            {activeTab === "pw" && (
              <div className="space-y-6 animate-fade-in">
                <div className="bg-bg-card/40 border border-border-color p-6 rounded-2xl">
                  <div className="flex items-center gap-2 mb-4 font-mono text-xs font-bold text-neon-purple uppercase">
                    <span className="w-1.5 h-1.5 rounded-full bg-neon-purple" />
                    Interactive Entropy Assessment
                  </div>

                  <div className="space-y-4">
                    <div>
                      <label className="block text-xs uppercase font-mono text-text-dim mb-1">Key Phrase / Password</label>
                      <div className="flex gap-2">
                        <input
                          type={showPassword ? "text" : "password"}
                          value={passwordInput}
                          onChange={(e) => setPasswordInput(e.target.value)}
                          placeholder="Type password matrix here..."
                          className="flex-1 bg-bg-darker/60 border border-border-color focus:border-neon-purple focus:outline-none px-4 py-2.5 rounded-xl font-mono text-sm transition-colors"
                        />
                        <button
                          onClick={() => setShowPassword(!showPassword)}
                          className="px-3 border border-border-color hover:border-neon-purple font-mono text-xs rounded-xl text-text-muted hover:text-slate-100 transition-colors"
                        >
                          {showPassword ? "Hide" : "Show"}
                        </button>
                        <button
                          onClick={generateSecurePassword}
                          className="px-4 bg-neon-purple hover:bg-neon-purple/80 text-bg-darker font-mono text-xs font-bold rounded-xl active:scale-95 transition-all shadow-lg shadow-neon-purple/5"
                        >
                          Auto Generate
                        </button>
                      </div>
                    </div>

                    {/* DYNAMIC SEGMENTS */}
                    {passwordInput && pwAnalysis && (
                      <div className="space-y-2">
                        <div className="flex gap-1.5">
                          {[1, 2, 3, 4, 5].map((index) => {
                            const active = index <= pwAnalysis.score;
                            let barColor = "bg-slate-800";
                            if (active) {
                              if (pwAnalysis.score <= 2) barColor = "bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.2)]";
                              else if (pwAnalysis.score === 3) barColor = "bg-amber-500 shadow-[0_0_8px_rgba(245,158,11,0.2)]";
                              else if (pwAnalysis.score === 4) barColor = "bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.2)]";
                              else barColor = "bg-cyan-500 shadow-[0_0_8px_rgba(6,182,212,0.2)]";
                            }
                            return (
                              <div key={index} className={`flex-1 h-1.5 rounded transition-all duration-300 ${barColor}`} />
                            );
                          })}
                        </div>
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className="text-text-dim">Strength Matrix:</span>
                          <span className={`px-2.5 py-0.5 rounded-full font-extrabold ${pwAnalysis.colorClass}`}>
                            {pwAnalysis.level}
                          </span>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {/* STATS PANELS */}
                {passwordInput && pwAnalysis && (
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4 animate-fade-in">
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className={`font-mono text-lg font-bold ${
                        pwAnalysis.entropy < 40 ? "text-red-400" : pwAnalysis.entropy < 60 ? "text-amber-400" : "text-emerald-400"
                      }`}>{pwAnalysis.entropy}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Entropy (Bits)</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-blue">{pwAnalysis.length}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">String Length</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className="font-mono text-lg font-bold text-neon-purple">{pwAnalysis.charsetSize}</div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">Charset Scope</div>
                    </div>
                    <div className="bg-bg-card/20 border border-border-color/60 rounded-xl p-4 text-center">
                      <div className={`font-mono text-base font-bold truncate px-1 ${pwAnalysis.crackColor}`}>
                        {pwAnalysis.crackTime}
                      </div>
                      <div className="text-[10px] font-mono uppercase tracking-widest text-text-dim mt-1">GPU Brute Force</div>
                    </div>
                  </div>
                )}

                {/* CHECKLIST */}
                {passwordInput && pwAnalysis && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 animate-fade-in">
                    <div className="bg-bg-card/40 border border-border-color p-5 rounded-2xl">
                      <div className="flex items-center gap-2 mb-3 font-mono text-xs font-bold text-neon-blue uppercase">
                        <span className="w-1.5 h-1.5 rounded-full bg-neon-blue" />
                        Entropy Parameters Checklist
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-2">
                        {pwAnalysis.checks.map((chk, i) => (
                          <div key={i} className="flex items-center gap-2 text-xs font-mono">
                            <span className={`text-base font-bold leading-none ${chk.pass ? "text-emerald-400" : "text-text-dim"}`}>
                              {chk.pass ? "✓" : "○"}
                            </span>
                            <span className={chk.pass ? "text-text-main" : "text-text-dim"}>
                              {chk.label}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="bg-bg-card/40 border border-border-color p-5 rounded-2xl flex flex-col justify-between">
                      <div>
                        <div className="flex items-center gap-2 mb-2 font-mono text-xs font-bold text-neon-red uppercase">
                          <span className="w-1.5 h-1.5 rounded-full bg-neon-red" />
                          Risk Assessment
                        </div>
                        <div className={`p-4 rounded-xl border text-xs font-mono ${
                          pwAnalysis.isCommon || pwAnalysis.isShort
                            ? "bg-red-500/10 border-red-500/30 text-red-400"
                            : pwAnalysis.score >= 4
                              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                              : "bg-amber-500/10 border-amber-500/30 text-amber-400"
                        }`}>
                          {pwAnalysis.isCommon && (
                            <p>⚠️ DANGER: This matches a standard common dictionary index. It is vulnerable to immediate lookup cracking.</p>
                          )}
                          {!pwAnalysis.isCommon && pwAnalysis.isShort && (
                            <p>⚠️ CRITICAL WARNING: Plaintext is too short. Attack vectors will breach this space within seconds regardless of charset scope.</p>
                          )}
                          {!pwAnalysis.isCommon && !pwAnalysis.isShort && pwAnalysis.score >= 4 && (
                            <p>✓ SECURE: High complexity key phrase. Note: For persistent databases, store utilizing slow hashing (Argon2 or bcrypt) rather than bare SHA functions.</p>
                          )}
                          {!pwAnalysis.isCommon && !pwAnalysis.isShort && pwAnalysis.score < 4 && (
                            <p>⚠️ CAUTION: Key strength is mediocre. Append symbol variations or characters to expand keyspace volume.</p>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* HASH COMPILATIONS */}
                {passwordInput && pwAnalysis && (
                  <div className="space-y-3 animate-fade-in">
                    <div className="font-mono text-xs font-bold text-text-dim uppercase tracking-wider">
                      Compiling Key Signatures
                    </div>
                    {pwAnalysis.hashes.map((item) => (
                      <div key={item.algo} className="bg-bg-card/30 border border-border-color p-4 rounded-xl">
                        <div className="flex justify-between items-center mb-1 text-[11px] font-mono">
                          <span className="font-bold">{item.algo} Signature</span>
                          {item.warning && <span className="text-red-400 font-semibold">{item.warning}</span>}
                        </div>
                        <div className="mono-output p-2.5 rounded text-[11px] leading-relaxed break-all select-all">
                          {item.hash}
                        </div>
                        <div className="flex justify-end mt-2">
                          <button
                            onClick={() => copyToClipboard(item.hash, `pw-${item.algo}`)}
                            className={`px-3 py-1 font-mono text-[9px] rounded border transition-all ${
                              copiedStates[`pw-${item.algo}`]
                                ? "bg-neon-green/10 text-neon-green border-neon-green/30"
                                : "bg-bg-dark border-border-color hover:border-neon-purple text-text-muted hover:text-neon-purple"
                            }`}
                          >
                            {copiedStates[`pw-${item.algo}`] ? "Copied" : "Copy Hash"}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* ---------------------------------------------------- */}
            {/* PANEL: FILE HASH */}
            {/* ---------------------------------------------------- */}
            {activeTab === "file" && (
              <div className="space-y-6 animate-fade-in">
                <div 
                  onDragEnter={handleDrag}
                  onDragOver={handleDrag}
                  onDragLeave={handleDrag}
                  onDrop={handleDrop}
                  onClick={() => fileInputRef.current?.click()}
                  className={`border-2 border-dashed rounded-2xl p-10 text-center cursor-pointer transition-all duration-200 ${
                    dragActive
                      ? "border-neon-cyan bg-neon-cyan/5 text-neon-cyan"
                      : "border-border-color hover:border-neon-cyan/60 text-text-muted"
                  }`}
                >
                  <input
                    type="file"
                    ref={fileInputRef}
                    onChange={selectFile}
                    className="hidden"
                  />
                  <div className="text-4xl mb-3">📁</div>
                  <div className="font-mono text-sm font-bold text-slate-100 mb-1">
                    Drag and drop file here, or click to browse
                  </div>
                  <div className="text-xs text-text-dim font-mono max-w-md mx-auto">
                    Binary data is parsed locally in-memory. Massive files (ISO, installers) compile asynchronously without web interface locks.
                  </div>
                </div>

                {fileHashing && (
                  <div className="text-center py-8">
                    <div className="w-8 h-8 border-4 border-slate-800 border-t-neon-cyan rounded-full animate-spin mx-auto mb-3" />
                    <div className="text-xs font-mono text-neon-cyan">Generating binary digest matrix asynchronously...</div>
                  </div>
                )}

                {/* FILE INFORMATION CONTAINER */}
                {!fileHashing && fileToHash && (
                  <div className="bg-bg-card/45 border border-border-color rounded-2xl p-5 animate-fade-in">
                    <div className="flex items-center gap-2 mb-4 font-mono text-xs font-bold text-neon-cyan uppercase">
                      <span className="w-1.5 h-1.5 rounded-full bg-neon-cyan" />
                      Digest File Target info
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
                      <div>
                        <span className="text-text-dim block uppercase">File Name</span>
                        <span className="text-slate-100 font-bold truncate block">{fileToHash.name}</span>
                      </div>
                      <div>
                        <span className="text-text-dim block uppercase">File Size</span>
                        <span className="text-slate-100">{(fileToHash.size / 1024).toFixed(2)} KB</span>
                      </div>
                      <div>
                        <span className="text-text-dim block uppercase">MIME Type</span>
                        <span className="text-slate-100">{fileToHash.type || "unknown binary"}</span>
                      </div>
                      <div>
                        <span className="text-text-dim block uppercase">Compute Time</span>
                        <span className="text-neon-cyan font-bold">{fileComputeTime}</span>
                      </div>
                    </div>
                  </div>
                )}

                {/* SIGNATURE LIST */}
                {!fileHashing && fileHashes && (
                  <div className="space-y-3 animate-fade-in">
                    <div className="font-mono text-xs font-bold text-text-dim uppercase tracking-wider">
                      Binary Checksum Output
                    </div>
                    {Object.entries(fileHashes).map(([algo, hash]) => (
                      <div key={algo} className="bg-bg-card/30 border border-border-color p-4 rounded-xl">
                        <div className="flex justify-between items-center mb-1 text-[11px] font-mono">
                          <span className="font-bold">{algo}</span>
                          <span className={`px-2 py-0.5 rounded-full text-[9px] ${ALGO_METADATA[algo]?.style}`}>
                            {ALGO_METADATA[algo]?.status}
                          </span>
                        </div>
                        <div className="mono-output p-2.5 rounded text-[11px] leading-relaxed break-all select-all">
                          {hash}
                        </div>
                        <div className="flex justify-between items-center mt-2">
                          <span className="text-[10px] font-mono text-text-dim">
                            Length: {hash.length} Hex characters
                          </span>
                          <button
                            onClick={() => copyToClipboard(hash, `file-${algo}`)}
                            className={`px-3 py-1 font-mono text-[9px] rounded border transition-all ${
                              copiedStates[`file-${algo}`]
                                ? "bg-neon-green/10 text-neon-green border-neon-green/30"
                                : "bg-bg-dark border-border-color hover:border-neon-cyan text-text-muted hover:text-neon-cyan"
                            }`}
                          >
                            {copiedStates[`file-${algo}`] ? "Copied" : "Copy Hash"}
                          </button>
                        </div>
                      </div>
                    ))}

                    {/* DYNAMIC INTEGRITY CHECKER */}
                    <div className="bg-bg-card/40 border border-border-color p-5 rounded-2xl mt-4">
                      <div className="flex items-center gap-2 mb-3 font-mono text-xs font-bold text-neon-amber uppercase">
                        <span className="w-1.5 h-1.5 rounded-full bg-neon-amber" />
                        Verification Checker
                      </div>
                      
                      <div className="space-y-3">
                        <div>
                          <label className="block text-xs uppercase font-mono text-text-dim mb-1">Expected Hash Signature</label>
                          <input
                            type="text"
                            value={expectedFileHash}
                            onChange={(e) => setExpectedFileHash(e.target.value)}
                            placeholder="Paste original package checksum here..."
                            className="w-full bg-bg-darker/60 border border-border-color focus:border-neon-amber focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors"
                          />
                        </div>

                        <div className="flex flex-wrap items-end gap-3 justify-between">
                          <div>
                            <label className="block text-xs uppercase font-mono text-text-dim mb-1">Comparison Engine</label>
                            <select
                              value={verifyFileAlgo}
                              onChange={(e) => setVerifyFileAlgo(e.target.value)}
                              className="bg-bg-darker border border-border-color focus:border-neon-amber focus:outline-none px-3 py-2 rounded-lg font-mono text-sm transition-colors min-w-[150px]"
                            >
                              <option>MD5</option>
                              <option>SHA-1</option>
                              <option>SHA-256</option>
                              <option>SHA-512</option>
                            </select>
                          </div>
                          
                          <button
                            onClick={verifyFileIntegrity}
                            disabled={!expectedFileHash}
                            className={`px-5 py-2 font-mono text-xs font-bold rounded-lg transition-all ${
                              expectedFileHash
                                ? "bg-neon-amber hover:bg-neon-amber/80 text-bg-darker shadow-lg shadow-neon-amber/10 active:scale-95 cursor-pointer"
                                : "bg-bg-darker border border-border-color text-text-dim cursor-not-allowed"
                            }`}
                          >
                            Verify Integrity
                          </button>
                        </div>

                        {fileVerifyResult !== null && (
                          <div className={`mt-3 p-4 rounded-xl border text-center font-mono ${
                            fileVerifyResult 
                              ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400" 
                              : "bg-red-500/10 border-red-500/30 text-red-400"
                          }`}>
                            {fileVerifyResult 
                              ? "✓ FILE INTEGRITY VERIFIED: Package signature matches. No corruption detected." 
                              : "✗ MISMATCH ALERT: Computed signature diverges from reference string. File may be compromised."}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* ---------------------------------------------------- */}
            {/* PANEL: ALGORITHM INFO */}
            {/* ---------------------------------------------------- */}
            {activeTab === "info" && (
              <div className="space-y-6 animate-fade-in">
                <div className="bg-bg-card/40 border border-border-color rounded-2xl overflow-hidden">
                  <div className="p-5 border-b border-border-color">
                    <div className="flex items-center gap-2 font-mono text-xs font-bold text-neon-blue uppercase">
                      <span className="w-1.5 h-1.5 rounded-full bg-neon-blue" />
                      Cryptographic Hashing Reference Library
                    </div>
                  </div>
                  
                  <div className="overflow-x-auto">
                    <table className="w-full text-left font-mono text-xs border-collapse">
                      <thead>
                        <tr className="bg-bg-darker/60 text-text-dim border-b border-border-color">
                          <th className="p-4 font-bold uppercase">Algorithm</th>
                          <th className="p-4 font-bold uppercase">Output Space</th>
                          <th className="p-4 font-bold uppercase">Block Size</th>
                          <th className="p-4 font-bold uppercase">Rounds</th>
                          <th className="p-4 font-bold uppercase">Rating</th>
                          <th className="p-4 font-bold uppercase">NIST Standard</th>
                          <th className="p-4 font-bold uppercase">Security Application</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border-color/40">
                        {[
                          { name: "MD5", output: "128 bits", block: "512 bits", rounds: "64", rating: "★☆☆☆☆", status: "Broken", color: "text-red-400 bg-red-500/10 border-red-500/20", use: "Legacy checklists, basic non-secure file integrity checks." },
                          { name: "SHA-1", output: "160 bits", block: "512 bits", rounds: "80", rating: "★★☆☆☆", status: "Deprecated", color: "text-amber-400 bg-amber-500/10 border-amber-500/20", use: "Git object referencing, legacy signature legacy verification." },
                          { name: "SHA-256", output: "256 bits", block: "512 bits", rounds: "64", rating: "★★★★★", status: "Secure", color: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20", use: "TLS/SSL transactions, Bitcoin mining, system authorization." },
                          { name: "SHA-384", output: "384 bits", block: "1024 bits", rounds: "80", rating: "★★★★★", status: "Secure", color: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20", use: "High-security NSA Suite B deployments." },
                          { name: "SHA-512", output: "512 bits", block: "1024 bits", rounds: "80", rating: "★★★★★", status: "Secure", color: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20", use: "Standard code signing, enterprise hashing mechanisms." },
                          { name: "SHA-3-256", output: "256 bits", block: "1088 bits", rounds: "24", rating: "★★★★★", status: "Secure", color: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20", use: "Modern smart contracts, Keccak standards, post-quantum fallback." }
                        ].map((row) => (
                          <tr key={row.name} className="hover:bg-bg-card-hover/20 transition-colors">
                            <td className="p-4 font-bold text-slate-100">{row.name}</td>
                            <td className="p-4 text-text-muted">{row.output}</td>
                            <td className="p-4 text-text-muted">{row.block}</td>
                            <td className="p-4 text-text-muted">{row.rounds}</td>
                            <td className="p-4 text-neon-amber font-semibold">{row.rating}</td>
                            <td className="p-4">
                              <span className={`px-2 py-0.5 rounded-full text-[9px] font-bold ${row.color}`}>
                                {row.status}
                              </span>
                            </td>
                            <td className="p-4 text-text-muted max-w-xs truncate" title={row.use}>{row.use}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="bg-bg-card/40 border border-border-color rounded-2xl p-6">
                  <div className="flex items-center gap-2 mb-4 font-mono text-xs font-bold text-neon-amber uppercase">
                    <span className="w-1.5 h-1.5 rounded-full bg-neon-amber" />
                    Core Cryptographic Architecture Concepts
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6 font-mono text-xs leading-relaxed">
                    <div className="border border-border-color/40 p-4 rounded-xl">
                      <div className="font-bold text-neon-green mb-1.5">Preimage Resistance</div>
                      <p className="text-text-muted">
                        Given a hash output H(x), it is computationally impossible to invert the mathematical operations to discover the raw inputs x. This standardizes the hash as a secure one-way function.
                      </p>
                    </div>

                    <div className="border border-border-color/40 p-4 rounded-xl">
                      <div className="font-bold text-neon-green mb-1.5">Collision Resistance</div>
                      <p className="text-text-muted">
                        It must be mathematically impractical to locate any two distinct inputs x ≠ y such that H(x) = H(y). When structural collisions are simulated quickly, algorithms are marked as broken (MD5, SHA-1).
                      </p>
                    </div>

                    <div className="border border-border-color/40 p-4 rounded-xl">
                      <div className="font-bold text-neon-green mb-1.5">Avalanche Effect</div>
                      <p className="text-text-muted">
                        A minute change in the input parameters (even changing one bit value) cascades throughout the compression algorithm, altering the hash signature exponentially (~50% bit deviation) to maintain complete dispersion.
                      </p>
                    </div>

                    <div className="border border-border-color/40 p-4 rounded-xl">
                      <div className="font-bold text-neon-green mb-1.5">Determinism</div>
                      <p className="text-text-muted">
                        Identical input payloads must always resolve to the exact same cryptographic signature. This fundamental criteria ensures consistent checksum tracking across file transfers and repository controls.
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
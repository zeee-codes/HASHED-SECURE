"use client";
import { useState, useEffect } from "react";

export default function Home() {
  const [text, setText] = useState("");
  const [salt, setSalt] = useState("");
  const [algo, setAlgo] = useState("SHA-256");
  const [hash, setHash] = useState("");
  const [compare, setCompare] = useState("");
  const [fileHash, setFileHash] = useState("");

  async function generateHash(input: string, algorithm: string, salt: string) {
    const encoder = new TextEncoder();
    const data = encoder.encode(input + salt);
    const buffer = await crypto.subtle.digest(algorithm, data);
    const array = Array.from(new Uint8Array(buffer));
    return array.map(b => b.toString(16).padStart(2, "0")).join("");
  }

  async function handleFile(e: any) {
    const file = e.target.files[0];
    if (!file) return;

    const buffer = await file.arrayBuffer();
    const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
    const array = Array.from(new Uint8Array(hashBuffer));
    const hex = array.map(b => b.toString(16).padStart(2, "0")).join("");

    setFileHash(hex);
  }

  useEffect(() => {
    async function update() {
      if (text) {
        const h = await generateHash(text, algo, salt);
        setHash(h);
      } else {
        setHash("");
      }
    }
    update();
  }, [text, salt, algo]);

  return (
    <div style={{ padding: 30, fontFamily: "Arial" }}>
      <h1>🔐 Hash Toolkit</h1>

      {/* INPUT */}
      <input
        placeholder="Enter text"
        value={text}
        onChange={(e) => setText(e.target.value)}
      />
      <br />

      <input
        placeholder="Salt (optional)"
        value={salt}
        onChange={(e) => setSalt(e.target.value)}
      />
      <br />

      <select value={algo} onChange={(e) => setAlgo(e.target.value)}>
        <option value="SHA-256">SHA-256</option>
        <option value="SHA-1">SHA-1</option>
        <option value="SHA-512">SHA-512</option>
      </select>

      {/* HASH OUTPUT */}
      <h3>Hash:</h3>
      <textarea value={hash} readOnly rows={4} cols={60} />
      <br />
      <button onClick={() => navigator.clipboard.writeText(hash)}>
        Copy
      </button>

      {/* COMPARE */}
      <h3>Compare Hash</h3>
      <input
        placeholder="Enter hash to compare"
        value={compare}
        onChange={(e) => setCompare(e.target.value)}
      />
      {compare && (
        <p>{compare === hash ? "✅ Match" : "❌ Not Match"}</p>
      )}

      {/* FILE HASH */}
      <h3>File Hash (SHA-256)</h3>
      <input type="file" onChange={handleFile} />
      {fileHash && <textarea value={fileHash} readOnly rows={4} cols={60} />}
    </div>
  );
}
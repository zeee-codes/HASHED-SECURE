"use client";
import { useState } from "react";
import { generateHash } from "../lib/hash";

export default function HashInput({ setHash }) {
  const [text, setText] = useState("");
  const [salt, setSalt] = useState("");
  const [algo, setAlgo] = useState("SHA-256");

  const handleChange = async (value) => {
    setText(value);
    if (value) {
      const h = await generateHash(value, algo, salt);
      setHash(h);
    } else {
      setHash("");
    }
  };

  return (
    <div>
      <input
        placeholder="Enter text"
        value={text}
        onChange={(e) => handleChange(e.target.value)}
      />

      <br />

      <input
        placeholder="Salt (optional)"
        value={salt}
        onChange={(e) => setSalt(e.target.value)}
      />

      <br />

      <select onChange={(e) => setAlgo(e.target.value)}>
        <option>SHA-256</option>
        <option>SHA-1</option>
        <option>SHA-512</option>
      </select>
    </div>
  );
}
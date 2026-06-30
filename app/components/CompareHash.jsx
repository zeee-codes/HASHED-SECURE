"use client";
import { useState } from "react";

export default function CompareHash({ hash }) {
  const [input, setInput] = useState("");

  return (
    <div>
      <h3>Compare Hash</h3>

      <input
        placeholder="Enter hash to compare"
        value={input}
        onChange={(e) => setInput(e.target.value)}
      />

      {input && (
        <p>
          {input === hash ? "✅ Match" : "❌ Not Match"}
        </p>
      )}
    </div>
  );
}
import CryptoJS from 'crypto-js';

/**
 * Calculates the hash of a text string with optional salt, using the specified algorithm and output encoding.
 */
export function calculateTextHash(
  text: string,
  algorithm: string,
  salt: string = '',
  encoding: string = 'hex'
): string {
  const input = text + salt;
  let hash;
  
  switch (algorithm.toUpperCase()) {
    case 'MD5':
      hash = CryptoJS.MD5(input);
      break;
    case 'SHA-1':
      hash = CryptoJS.SHA1(input);
      break;
    case 'SHA-256':
      hash = CryptoJS.SHA256(input);
      break;
    case 'SHA-384':
      hash = CryptoJS.SHA384(input);
      break;
    case 'SHA-512':
      hash = CryptoJS.SHA512(input);
      break;
    case 'SHA-3':
    case 'SHA-3-256':
      hash = CryptoJS.SHA3(input, { outputLength: 256 });
      break;
    default:
      hash = CryptoJS.SHA256(input);
  }

  if (encoding === 'b64') {
    return hash.toString(CryptoJS.enc.Base64);
  }
  if (encoding === 'up') {
    return hash.toString(CryptoJS.enc.Hex).toUpperCase();
  }
  return hash.toString(CryptoJS.enc.Hex);
}

/**
 * Calculates Shannon Entropy of a string to estimate input randomness.
 */
export function calculateShannonEntropy(str: string): number {
  if (!str) return 0;
  const frequencies: Record<string, number> = {};
  for (let i = 0; i < str.length; i++) {
    const char = str[i];
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  
  let entropy = 0;
  const len = str.length;
  for (const char in frequencies) {
    const p = frequencies[char] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Converts ArrayBuffer to CryptoJS WordArray.
 */
export function arrayBufferToWordArray(ab: ArrayBuffer): CryptoJS.lib.WordArray {
  const u8 = new Uint8Array(ab);
  const words: number[] = [];
  for (let i = 0; i < u8.length; i += 4) {
    words.push(
      (u8[i] << 24) |
      ((u8[i + 1] || 0) << 16) |
      ((u8[i + 2] || 0) << 8) |
      (u8[i + 3] || 0)
    )
  }
  return CryptoJS.lib.WordArray.create(words, u8.length);
}

/**
 * Asynchronously calculates the hash of a local File object.
 * Utilizes hardware-accelerated Web Crypto API for SHA-1, SHA-256, and SHA-512 for speed
 * and to prevent memory overflows. Falls back to CryptoJS for MD5.
 */
export async function calculateFileHash(
  file: File,
  algorithm: string
): Promise<string> {
  const algoUpper = algorithm.toUpperCase();
  
  // Use native SubtleCrypto for standard secure hashes - extremely fast, supports large files (>500MB)
  if (algoUpper === 'SHA-256' || algoUpper === 'SHA-512' || algoUpper === 'SHA-1') {
    const buffer = await file.arrayBuffer();
    const subtleAlgo = algoUpper === 'SHA-1' ? 'SHA-1' : algoUpper === 'SHA-256' ? 'SHA-256' : 'SHA-512';
    const hashBuffer = await crypto.subtle.digest(subtleAlgo, buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }
  
  // Fallback to CryptoJS for MD5 and other algorithms
  const buffer = await file.arrayBuffer();
  const wordArr = arrayBufferToWordArray(buffer);
  let hash;
  
  switch (algoUpper) {
    case 'MD5':
      hash = CryptoJS.MD5(wordArr);
      break;
    case 'SHA-384':
      hash = CryptoJS.SHA384(wordArr);
      break;
    case 'SHA-3':
    case 'SHA-3-256':
      hash = CryptoJS.SHA3(wordArr, { outputLength: 256 });
      break;
    default:
      hash = CryptoJS.SHA256(wordArr);
  }
  
  return hash.toString(CryptoJS.enc.Hex);
}

/**
 * Calculates HMAC signature for a message using a key, algorithm, and encoding format.
 */
export function calculateHMAC(
  message: string,
  key: string,
  algorithm: string,
  keyIsHex: boolean = false,
  encoding: string = 'hex'
): string {
  const parsedKey = keyIsHex ? CryptoJS.enc.Hex.parse(key) : key;
  let hmac;

  switch (algorithm.toUpperCase()) {
    case 'MD5':
      hmac = CryptoJS.HmacMD5(message, parsedKey);
      break;
    case 'SHA-1':
      hmac = CryptoJS.HmacSHA1(message, parsedKey);
      break;
    case 'SHA-256':
      hmac = CryptoJS.HmacSHA256(message, parsedKey);
      break;
    case 'SHA-384':
      hmac = CryptoJS.HmacSHA384(message, parsedKey);
      break;
    case 'SHA-512':
      hmac = CryptoJS.HmacSHA512(message, parsedKey);
      break;
    default:
      hmac = CryptoJS.HmacSHA256(message, parsedKey);
  }

  if (encoding === 'b64') {
    return hmac.toString(CryptoJS.enc.Base64);
  }
  if (encoding === 'up') {
    return hmac.toString(CryptoJS.enc.Hex).toUpperCase();
  }
  return hmac.toString(CryptoJS.enc.Hex);
}

/**
 * Derives a cryptographic key from a passphrase and salt using PBKDF2.
 */
export function derivePBKDF2Key(
  passphrase: string,
  salt: string,
  iterations: number,
  keySizeBits: number,
  algorithm: string
): string {
  const keySizeWords = keySizeBits / 32;
  let hasher = CryptoJS.algo.SHA256;

  switch (algorithm.toUpperCase()) {
    case 'SHA-1':
      hasher = CryptoJS.algo.SHA1;
      break;
    case 'SHA-256':
      hasher = CryptoJS.algo.SHA256;
      break;
    case 'SHA-512':
      hasher = CryptoJS.algo.SHA512;
      break;
    default:
      hasher = CryptoJS.algo.SHA256;
  }

  const derivedKey = CryptoJS.PBKDF2(passphrase, salt, {
    keySize: keySizeWords,
    iterations: iterations,
    hasher: hasher
  });

  return derivedKey.toString(CryptoJS.enc.Hex);
}


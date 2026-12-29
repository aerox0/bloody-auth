import { createHmac, randomBytes } from "node:crypto";
import { keccak_256 } from "@noble/hashes/sha3.js";

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HALF_N = N >> 1n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

type Point = { x: bigint; y: bigint } | null;

function mod(a: bigint, m: bigint = P): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a: bigint, m: bigint = P): bigint {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("inverse does not exist");
  return mod(t, m);
}

function modPow(base: bigint, exponent: bigint, m: bigint = P): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b, m);
    b = mod(b * b, m);
    e >>= 1n;
  }
  return result;
}

function pointAdd(a: Point, b: Point): Point {
  if (a === null) return b;
  if (b === null) return a;
  if (a.x === b.x) {
    if (mod(a.y + b.y) === 0n) return null;
    const lambda = mod(3n * a.x * a.x * modInv(2n * a.y));
    const x = mod(lambda * lambda - 2n * a.x);
    const y = mod(lambda * (a.x - x) - a.y);
    return { x, y };
  }
  const lambda = mod((b.y - a.y) * modInv(b.x - a.x));
  const x = mod(lambda * lambda - a.x - b.x);
  const y = mod(lambda * (a.x - x) - a.y);
  return { x, y };
}

function pointMul(scalar: bigint, point: Point): Point {
  if (scalar < 0n) throw new Error("negative scalar");
  let result: Point = null;
  let addend = point;
  let k = scalar;
  while (k > 0n) {
    if (k & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return result;
}

const G: Point = { x: GX, y: GY };

function bytesToBigInt(bytes: Uint8Array): bigint {
  let out = 0n;
  for (const byte of bytes) out = (out << 8n) | BigInt(byte);
  return out;
}

function bigIntToBytes(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i -= 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("invalid hex");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

export function siweKeccak256(data: Uint8Array): Uint8Array {
  return keccak_256(data);
}

export function siweChecksumAddress(address: string): string {
  const clean = address.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(clean)) {
    throw new Error("invalid Ethereum address");
  }
  const hash = bytesToHex(keccak_256(new TextEncoder().encode(clean)));
  let out = "0x";
  for (let i = 0; i < 40; i += 1) {
    const nibble = Number.parseInt(hash[i]!, 16);
    out += nibble >= 8 ? clean[i]!.toUpperCase() : clean[i]!;
  }
  return out;
}

export function siweEip191Hash(message: string): Uint8Array {
  const body = new TextEncoder().encode(message);
  const prefix = new TextEncoder().encode(
    `\x19Ethereum Signed Message:\n${body.length}`,
  );
  const combined = new Uint8Array(prefix.length + body.length);
  combined.set(prefix, 0);
  combined.set(body, prefix.length);
  return keccak_256(combined);
}

export function siweAddressFromPrivateKey(privateKey: string): string {
  const d = bytesToBigInt(hexToBytes(privateKey));
  if (d <= 0n || d >= N) throw new Error("invalid private key");
  const publicKey = pointMul(d, G);
  if (publicKey === null) throw new Error("invalid public key");
  const raw = new Uint8Array(64);
  raw.set(bigIntToBytes(publicKey.x, 32), 0);
  raw.set(bigIntToBytes(publicKey.y, 32), 32);
  const digest = keccak_256(raw);
  return siweChecksumAddress(`0x${bytesToHex(digest.slice(12))}`);
}

function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  const h = createHmac("sha256", key);
  h.update(data);
  return new Uint8Array(h.digest());
}

function deterministicNonce(privateKey: bigint, hash: Uint8Array): bigint {
  const x = bigIntToBytes(privateKey, 32);
  const z = mod(bytesToBigInt(hash), N);
  const h1 = bigIntToBytes(z, 32);
  let v: Uint8Array<ArrayBufferLike> = new Uint8Array(32).fill(0x01);
  let k: Uint8Array<ArrayBufferLike> = new Uint8Array(32).fill(0x00);
  const joined = (tag: number): Uint8Array => {
    const out = new Uint8Array(v.length + 1 + x.length + h1.length);
    out.set(v, 0);
    out[v.length] = tag;
    out.set(x, v.length + 1);
    out.set(h1, v.length + 1 + x.length);
    return out;
  };
  k = hmacSha256(k, joined(0x00));
  v = hmacSha256(k, v);
  k = hmacSha256(k, joined(0x01));
  v = hmacSha256(k, v);
  for (let attempt = 0; attempt < 1024; attempt += 1) {
    v = hmacSha256(k, v);
    const candidate = bytesToBigInt(v);
    if (candidate > 0n && candidate < N) return candidate;
    const retry = new Uint8Array(v.length + 1);
    retry.set(v, 0);
    retry[v.length] = 0x00;
    k = hmacSha256(k, retry);
    v = hmacSha256(k, v);
  }
  throw new Error("deterministic nonce generation failed");
}

export function siweSignMessage(message: string, privateKey: string): string {
  const d = bytesToBigInt(hexToBytes(privateKey));
  if (d <= 0n || d >= N) throw new Error("invalid private key");
  const hash = siweEip191Hash(message);
  const z = mod(bytesToBigInt(hash), N);
  let k = deterministicNonce(d, hash);
  for (let attempt = 0; attempt < 64; attempt += 1) {
    const point = pointMul(k, G);
    if (point !== null) {
      const r = mod(point.x, N);
      if (r !== 0n) {
        const s0 = mod(modInv(k, N) * (z + r * d), N);
        if (s0 !== 0n) {
          let s = s0;
          let recid = (point.y & 1n) === 0n ? 0 : 1;
          if (s > HALF_N) {
            s = N - s;
            recid ^= 1;
          }
          const sig = new Uint8Array(65);
          sig.set(bigIntToBytes(r, 32), 0);
          sig.set(bigIntToBytes(s, 32), 32);
          sig[64] = 27 + recid;
          return `0x${bytesToHex(sig)}`;
        }
      }
    }
    const next = mod(bytesToBigInt(hmacSha256(bigIntToBytes(k, 32), hash)), N);
    k = next === 0n ? k + 1n : next;
  }
  throw new Error("signing failed");
}

export function siweRecoverAddress(
  message: string,
  signature: string,
): string | null {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) return null;
  const raw = hexToBytes(signature.slice(2));
  const r = bytesToBigInt(raw.slice(0, 32));
  const s = bytesToBigInt(raw.slice(32, 64));
  const v = raw[64]!;
  let recid: number;
  if (v === 27 || v === 0) recid = 0;
  else if (v === 28 || v === 1) recid = 1;
  else return null;
  if (r <= 0n || r >= N || s <= 0n || s >= N || s > HALF_N) return null;
  const x = r;
  const y2 = mod(x * x * x + 7n);
  let y = modPow(y2, (P + 1n) / 4n);
  if (mod(y * y) !== y2) return null;
  if ((y & 1n) !== BigInt(recid)) y = P - y;
  const R: Point = { x, y };
  const hash = siweEip191Hash(message);
  const z = mod(bytesToBigInt(hash), N);
  const rInv = modInv(r, N);
  const u1 = mod(-z * rInv, N);
  const u2 = mod(s * rInv, N);
  const q = pointAdd(pointMul(u1, G), pointMul(u2, R));
  if (q === null) return null;
  const rawPub = new Uint8Array(64);
  rawPub.set(bigIntToBytes(q.x, 32), 0);
  rawPub.set(bigIntToBytes(q.y, 32), 32);
  const digest = keccak_256(rawPub);
  return siweChecksumAddress(`0x${bytesToHex(digest.slice(12))}`);
}

export function siweVerifyMessage(
  message: string,
  signature: string,
  address: string,
): boolean {
  const recovered = siweRecoverAddress(message, signature);
  if (recovered === null) return false;
  return recovered.toLowerCase() === address.toLowerCase();
}

export function siweRandomNonce(length = 17): string {
  const alphabet =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const maxValid = Math.floor(256 / alphabet.length) * alphabet.length;
  let out = "";
  while (out.length < length) {
    for (const byte of randomBytes(Math.max(length * 2, 8))) {
      if (byte >= maxValid) continue;
      out += alphabet[byte % alphabet.length];
      if (out.length >= length) break;
    }
  }
  return out;
}

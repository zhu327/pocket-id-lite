/**
 * Minimal base64url helpers built on the Web Crypto / platform primitives
 * available inside Cloudflare Workers.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** A `Uint8Array` backed by a plain (non-shared) `ArrayBuffer`, matching `BufferSource`. */
export type Bytes = Uint8Array<ArrayBuffer>;

export function bytesToBase64Url(bytes: Bytes | ArrayBuffer): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (let i = 0; i < u8.length; i++) {
    binary += String.fromCharCode(u8[i] as number);
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function base64UrlToBytes(input: string): Bytes {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToText(bytes: Bytes): string {
  return textDecoder.decode(bytes);
}

export function textToBytes(text: string): Bytes {
  return textEncoder.encode(text);
}

export function base64UrlEncodeText(text: string): string {
  return bytesToBase64Url(textToBytes(text));
}

export function base64UrlDecodeText(input: string): string {
  return bytesToText(base64UrlToBytes(input));
}

export function randomBytes(length: number): Bytes {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

/** Cryptographically random, URL-safe token (base64url encoded). */
export function randomToken(byteLength = 32): string {
  return bytesToBase64Url(randomBytes(byteLength));
}

export function randomId(prefix: string, byteLength = 16): string {
  return `${prefix}_${randomToken(byteLength)}`;
}

/** @returns an ArrayBuffer view usable as an SQLite BLOB binding. */
export function toArrayBuffer(bytes: Bytes): ArrayBuffer {
  // Copy the view's exact contents so BLOB bindings never see adjacent bytes
  // when the source Uint8Array is a sub-view of a larger buffer.
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export function fromArrayBuffer(value: ArrayBuffer | ArrayBufferView<ArrayBufferLike> | null | undefined): Bytes {
  if (value === null || value === undefined) return new Uint8Array(0);
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    const buffer = value.buffer as ArrayBuffer;
    return new Uint8Array(buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
  }
  return new Uint8Array(value);
}

import crypto from 'node:crypto'

// Derive the swarm topic (public discovery key) and the encryption key from
// the shared secret. Domain separation ensures the topic cannot be turned
// back into the secret or the encryption key.
export function deriveKeys(secret) {
  const topic = crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from('quantum-engtang/topic/v1', 'utf8'), secret]))
    .digest()
  const key = crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from('quantum-engtang/key/v1', 'utf8'), secret]))
    .digest()
  return { topic, key }
}

// A proof value used during the handshake. Both peers compute the same value
// only if they hold the same encryption key, so a mismatch proves the two
// sides used different recognition strings.
export function keyProof(key) {
  return crypto.createHmac('sha256', key).update('quantum-engtang/handshake/v1').digest('hex')
}

// 96-bit nonce for AES-256-GCM: an 8-byte random prefix (sent in metadata)
// plus a 32-bit chunk index. Guarantees uniqueness for up to 2^32 chunks.
export function makeNonce(prefix8, index) {
  const nonce = Buffer.alloc(12)
  prefix8.copy(nonce, 0)
  nonce.writeUInt32BE(index >>> 0, 8)
  return nonce
}

// Encrypt a single chunk with AES-256-GCM. Each chunk gets its own tag, so
// the receiver can verify integrity chunk-by-chunk in real time.
export function encryptChunk(key, nonce, plaintext) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return { ciphertext, tag }
}

// Decrypt a chunk and authenticate it. Throws if the tag is invalid, meaning
// the chunk was tampered with or corrupted in transit.
export function decryptChunk(key, nonce, ciphertext, tag) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()])
}

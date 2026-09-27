import crypto from 'node:crypto'

// Derive the swarm topic (public discovery key) and the handshake key from
// the shared secret. Domain separation ensures the topic cannot be turned
// back into the secret or the handshake key.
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
// only if they hold the same recognition secret, so a mismatch proves the two
// sides used different recognition strings. This is peer authentication, not
// encryption: file data is sent in the clear.
export function keyProof(key) {
  return crypto.createHmac('sha256', key).update('quantum-engtang/handshake/v1').digest('hex')
}

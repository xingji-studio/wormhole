import crypto from 'node:crypto'

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

// RFC 4648 base32 (no padding). Pure ASCII alphabet (A-Z, 2-7) so the
// resulting string is completely unaffected by text encodings, line wrapping,
// copy/paste normalization, etc.
export function base32Encode(input) {
  input = Buffer.from(input)
  let buffer = 0
  let bits = 0
  let out = ''
  for (let i = 0; i < input.length; i++) {
    buffer = (buffer << 8) | input[i]
    bits += 8
    while (bits >= 5) {
      bits -= 5
      out += ALPHABET[(buffer >>> bits) & 31]
      buffer &= (1 << bits) - 1
    }
  }
  if (bits > 0) out += ALPHABET[(buffer << (5 - bits)) & 31]
  return out
}

export function base32Decode(input) {
  const clean = String(input).toUpperCase().replace(/[^A-Z2-7]/g, '')
  let buffer = 0
  let bits = 0
  const out = []
  for (let i = 0; i < clean.length; i++) {
    const idx = ALPHABET.indexOf(clean[i])
    if (idx === -1) throw new Error(`无效的识别信息字符：${clean[i]}`)
    buffer = (buffer << 5) | idx
    bits += 5
    if (bits >= 8) {
      bits -= 8
      out.push((buffer >>> bits) & 0xff)
      buffer &= (1 << bits) - 1
    }
  }
  return Buffer.from(out)
}

// Generate a recognition code: a 256-bit random secret plus a 32-bit
// checksum, encoded as base32 and grouped in blocks of 5 for readability.
// Returns both the display string and the raw secret used for key derivation.
export function generateRecognition() {
  const secret = crypto.randomBytes(32)
  const checksum = crypto.createHash('sha256').update(secret).digest().subarray(0, 4)
  const code = base32Encode(Buffer.concat([secret, checksum]))
  const recognition = code.replace(/(.{5})/g, '$1-').replace(/-$/, '')
  return { recognition, secret }
}

// Parse a recognition string, verify its checksum, and return the raw secret.
export function parseRecognition(input) {
  const buf = base32Decode(input)
  if (buf.length !== 36) {
    throw new Error('识别信息长度不正确，请确认已完整输入对方提供的识别信息')
  }
  const secret = buf.subarray(0, 32)
  const checksum = buf.subarray(32, 36)
  const expected = crypto.createHash('sha256').update(secret).digest().subarray(0, 4)
  if (!checksum.equals(expected)) {
    throw new Error('识别信息校验失败，请确认与对方提供的一致且没有输入错误')
  }
  return secret
}

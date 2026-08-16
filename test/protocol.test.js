import test from 'node:test'
import assert from 'node:assert'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Duplex } from 'streamx'
import {
  base32Encode,
  base32Decode,
  generateRecognition,
  parseRecognition,
} from '../src/base32.js'
import { deriveKeys, makeNonce, encryptChunk, decryptChunk, keyProof } from '../src/crypto.js'
import { createConnection } from '../src/frame.js'
import { senderHandshake, receiverHandshake, sendFile, receiveFile, T } from '../src/transfer.js'

// In-memory duplex pair built on streamx (same stream type hyperswarm uses).
function createPair({ corruptAB } = {}) {
  let a, b
  const ab = (data) => (corruptAB ? corruptAB(data) : data)
  a = new Duplex({
    read(cb) {
      cb(null)
    },
    write(data, cb) {
      b.push(ab(Buffer.from(data)))
      cb(null)
    },
    final(cb) {
      b.push(null)
      cb(null)
    },
  })
  b = new Duplex({
    read(cb) {
      cb(null)
    },
    write(data, cb) {
      a.push(Buffer.from(data))
      cb(null)
    },
    final(cb) {
      a.push(null)
      cb(null)
    },
  })
  return { a, b }
}

test('base32 round-trips arbitrary bytes', () => {
  for (const len of [1, 4, 5, 32, 36, 100, 255]) {
    const data = crypto.randomBytes(len)
    assert.deepStrictEqual(base32Decode(base32Encode(data)), data)
  }
})

test('base32 output is pure ASCII and stable', () => {
  const data = crypto.randomBytes(36)
  const encoded = base32Encode(data)
  assert.match(encoded, /^[A-Z2-7]+$/)
  // Decoding is tolerant of case, dashes and spaces.
  assert.deepStrictEqual(base32Decode(encoded.toLowerCase()), data)
  assert.deepStrictEqual(base32Decode(encoded.replace(/(.{5})/g, '$1-')), data)
})

test('recognition generates a valid code and round-trips', () => {
  const { recognition, secret } = generateRecognition()
  assert.match(recognition, /^[A-Z2-7]{5}(-[A-Z2-7]{5})*-[A-Z2-7]{1,5}$/)
  assert.strictEqual(recognition.replace(/-/g, '').length, 58)
  assert.deepStrictEqual(parseRecognition(recognition), secret)
  assert.deepStrictEqual(parseRecognition(recognition.replace(/-/g, '').toLowerCase()), secret)
})

test('recognition rejects tampered codes', () => {
  const { recognition } = generateRecognition()
  const chars = recognition.replace(/-/g, '').split('')
  chars[0] = chars[0] === 'A' ? 'B' : 'A'
  const tampered = chars.join('')
  assert.throws(() => parseRecognition(tampered), /校验失败|长度不正确/)
})

test('AES-256-GCM chunk round-trips and detects tampering', () => {
  const key = crypto.randomBytes(32)
  const prefix = crypto.randomBytes(8)
  const plaintext = crypto.randomBytes(1024 * 1024)
  const nonce = makeNonce(prefix, 7)
  const { ciphertext, tag } = encryptChunk(key, nonce, plaintext)
  assert.deepStrictEqual(decryptChunk(key, nonce, ciphertext, tag), plaintext)

  const tampered = Buffer.from(ciphertext)
  tampered[tampered.length - 1] ^= 0xff
  assert.throws(() => decryptChunk(key, nonce, tampered, tag))
})

test('end-to-end transfer is encrypted and byte-identical', async (t) => {
  const secret = crypto.randomBytes(32)
  const { key } = deriveKeys(secret)

  const source = path.join(os.tmpdir(), `quantum-engtang-src-${crypto.randomBytes(4).toString('hex')}.bin`)
  const destDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'quantum-engtang-dest-'))
  const size = 5 * 1024 * 1024 + 12345 // not a multiple of chunk size
  const payload = crypto.randomBytes(size)
  await fs.promises.writeFile(source, payload)

  const { a, b } = createPair()
  const senderConn = createConnection(a)
  const receiverConn = createConnection(b)

  let receivedPath
  await Promise.all([
    (async () => {
      await senderHandshake(senderConn, key)
      await sendFile(senderConn, key, source)
    })(),
    (async () => {
      await receiverHandshake(receiverConn, key)
      const info = await receiveFile(receiverConn, key, destDir)
      receivedPath = info.path
    })(),
  ])

  const received = await fs.promises.readFile(receivedPath)
  assert.deepStrictEqual(received, payload)
  assert.strictEqual(path.basename(receivedPath), path.basename(source))
  assert.strictEqual(
    crypto.createHash('sha256').update(received).digest('hex'),
    crypto.createHash('sha256').update(payload).digest('hex')
  )
  await fs.promises.rm(destDir, { recursive: true, force: true })
  await fs.promises.unlink(source)
})

test('corrupted chunk is detected in real time and transfer aborts', async () => {
  const secret = crypto.randomBytes(32)
  const { key } = deriveKeys(secret)

  const source = path.join(os.tmpdir(), `quantum-engtang-src-${crypto.randomBytes(4).toString('hex')}.bin`)
  const destDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'quantum-engtang-dest-'))
  const payload = crypto.randomBytes(3 * 1024 * 1024)
  await fs.promises.writeFile(source, payload)

  let corrupted = false
  const { a, b } = createPair({
    // Flip the last ciphertext byte of the first CHUNK frame on the wire.
    corruptAB: (data) => {
      if (!corrupted && data.length > 21 && data[0] === T.CHUNK) {
        corrupted = true
        const c = Buffer.from(data)
        c[c.length - 1] ^= 0xff
        return c
      }
      return data
    },
  })

  const senderConn = createConnection(a)
  const receiverConn = createConnection(b)

  await assert.rejects(
    Promise.all([
      (async () => {
        await senderHandshake(senderConn, key)
        await sendFile(senderConn, key, source)
      })(),
      (async () => {
        await receiverHandshake(receiverConn, key)
        await receiveFile(receiverConn, key, destDir)
      })(),
    ])
  )

  assert.strictEqual(corrupted, true)
  // No partial file should be left behind.
  const leftovers = await fs.promises.readdir(destDir)
  assert.deepStrictEqual(leftovers, [])
  a.destroy()
  b.destroy()
  await fs.promises.rm(destDir, { recursive: true, force: true })
  await fs.promises.unlink(source)
})

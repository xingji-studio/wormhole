import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { pack, packBinary, writeFrame } from './frame.js'
import {
  deriveKeys,
  keyProof,
  encryptChunk,
  decryptChunk,
  makeNonce,
} from './crypto.js'

export { deriveKeys, keyProof }

export const VERSION = 1
export const CHUNK_SIZE = 1024 * 1024 // 1 MiB chunks -> realtime per-chunk verification
const HANDSHAKE_TIMEOUT = 30_000
const RESULT_TIMEOUT = 60_000

export const T = {
  HELLO: 0x01,
  HELLO_ACK: 0x02,
  META: 0x03,
  CHUNK: 0x04,
  DONE: 0x05,
  RESULT: 0x06,
  ERROR: 0x07,
}

function uint32BE(n) {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n >>> 0)
  return b
}

function parseJson(body) {
  return JSON.parse(body.toString('utf8'))
}

async function hashFile(filePath) {
  const stat = await fs.promises.stat(filePath)
  const hash = crypto.createHash('sha256')
  await new Promise((resolve, reject) => {
    const s = fs.createReadStream(filePath)
    s.on('data', (c) => hash.update(c))
    s.on('end', resolve)
    s.on('error', reject)
  })
  return { size: stat.size, hash: hash.digest('hex') }
}

// Strip any directory components / path traversal from the received filename.
function sanitizeFilename(name) {
  const base = path.basename(String(name || 'unnamed'))
  return base.replace(/[\\/:*?"<>|]/g, '_') || 'unnamed'
}

// --- Handshake -------------------------------------------------------------

export async function senderHandshake(conn, key) {
  await writeFrame(conn.stream, pack(T.HELLO, { v: VERSION, proof: keyProof(key) }))
  const ack = parseJson(await conn.once(T.HELLO_ACK, HANDSHAKE_TIMEOUT))
  if (ack.v !== VERSION || ack.proof !== keyProof(key)) {
    throw new Error('握手失败：对方的识别信息不匹配')
  }
}

export async function receiverHandshake(conn, key) {
  const hello = parseJson(await conn.once(T.HELLO, HANDSHAKE_TIMEOUT))
  if (hello.v !== VERSION || hello.proof !== keyProof(key)) {
    throw new Error('握手失败：对方的识别信息不匹配')
  }
  await writeFrame(conn.stream, pack(T.HELLO_ACK, { v: VERSION, proof: keyProof(key) }))
}

// --- Send ------------------------------------------------------------------

export async function sendFile(conn, key, filePath, onProgress) {
  const { size, hash } = await hashFile(filePath)
  const filename = path.basename(filePath)
  const noncePrefix = crypto.randomBytes(8)

  await writeFrame(
    conn.stream,
    pack(T.META, {
      filename,
      size,
      hash,
      chunkSize: CHUNK_SIZE,
      noncePrefix: noncePrefix.toString('hex'),
    })
  )

  let sent = 0
  let index = 0
  const readStream = fs.createReadStream(filePath, { highWaterMark: CHUNK_SIZE })

  const sendLoop = (async () => {
    for await (const plaintext of readStream) {
      const nonce = makeNonce(noncePrefix, index)
      const { ciphertext, tag } = encryptChunk(key, nonce, plaintext)
      const body = Buffer.concat([uint32BE(index), tag, ciphertext])
      await writeFrame(conn.stream, packBinary(T.CHUNK, body))
      sent += plaintext.length
      index++
      if (onProgress) onProgress(sent, size)
    }
    await writeFrame(conn.stream, pack(T.DONE, { hash, size }))
  })()

  // Abort early if the receiver reports an error mid-transfer.
  const errPromise = new Promise((_, reject) => {
    conn.on(T.ERROR, (body) => {
      readStream.destroy()
      try {
        reject(new Error(parseJson(body).message || '对方中止了传输'))
      } catch {
        reject(new Error('对方中止了传输'))
      }
    })
  })

  const resultPromise = conn.once(T.RESULT, RESULT_TIMEOUT)
  resultPromise.catch(() => {}) // guard against unhandled rejection if we bail early

  await Promise.race([sendLoop, errPromise])

  const result = parseJson(await resultPromise)
  if (!result.ok) throw new Error(result.error || '接收方校验失败')
  return { size, hash }
}

// --- Receive ---------------------------------------------------------------

export function receiveFile(conn, key, saveDir, onProgress) {
  return new Promise((resolve, reject) => {
    let meta = null
    let noncePrefix = null
    let hash = null
    let received = 0
    let expectedIndex = 0
    let fileStream = null
    let tempPath = null
    let finalPath = null
    let settled = false

    const cleanup = () => {
      if (tempPath) fs.promises.unlink(tempPath).catch(() => {})
    }
    const fail = (err) => {
      if (settled) return
      settled = true
      try {
        if (fileStream) fileStream.destroy()
      } catch {}
      cleanup()
      writeFrame(conn.stream, pack(T.ERROR, { message: err.message })).catch(() => {})
      reject(err)
    }
    const succeed = (info) => {
      if (settled) return
      settled = true
      resolve(info)
    }

    conn.on(T.META, (body) => {
      try {
        const m = parseJson(body)
        meta = m
        noncePrefix = Buffer.from(m.noncePrefix, 'hex')
        hash = crypto.createHash('sha256')
        received = 0
        expectedIndex = 0
        const safeName = sanitizeFilename(m.filename)
        finalPath = path.join(saveDir, safeName)
        tempPath = `${finalPath}.quantum-engtang.part`
        fileStream = fs.createWriteStream(tempPath, { flags: 'wx' })
        fileStream.on('error', fail)
      } catch (e) {
        fail(e)
      }
    })

    conn.on(T.CHUNK, (body) => {
      try {
        if (!meta || !fileStream) return
        const index = body.readUInt32BE(0)
        if (index !== expectedIndex) {
          throw new Error(`数据块序号不匹配（期望 ${expectedIndex}，收到 ${index}）`)
        }
        const tag = body.subarray(4, 20)
        const ciphertext = body.subarray(20)
        const nonce = makeNonce(noncePrefix, index)
        // Authenticates the chunk in real time: a single corrupted/tampered
        // chunk throws immediately instead of after the whole transfer.
        const plaintext = decryptChunk(key, nonce, ciphertext, tag)
        hash.update(plaintext)
        received += plaintext.length
        expectedIndex++
        if (!fileStream.write(plaintext)) {
          conn.stream.pause()
          fileStream.once('drain', () => conn.stream.resume())
        }
        if (onProgress) onProgress(received, meta.size)
      } catch (e) {
        fail(e)
      }
    })

    conn.on(T.DONE, (body) => {
      ;(async () => {
        try {
          const d = parseJson(body)
          if (!fileStream) throw new Error('未收到文件元数据')
          fileStream.end()
          await new Promise((res, rej) => {
            fileStream.once('finish', res)
            fileStream.once('error', rej)
          })
          const actual = hash.digest('hex')
          if (actual !== meta.hash || received !== meta.size || received !== d.size) {
            cleanup()
            await writeFrame(conn.stream, pack(T.RESULT, { ok: false, error: '文件完整性校验失败' }))
            fail(new Error('文件完整性校验失败，已中止（不会保留损坏的文件）'))
            return
          }
          await fs.promises.rename(tempPath, finalPath)
          tempPath = null
          await writeFrame(conn.stream, pack(T.RESULT, { ok: true, hash: actual }))
          succeed({ path: finalPath, size: received, hash: actual })
        } catch (e) {
          fail(e)
        }
      })()
    })

    conn.on(T.ERROR, (body) => {
      try {
        fail(new Error(parseJson(body).message || '对方中止了传输'))
      } catch {
        fail(new Error('对方中止了传输'))
      }
    })

    conn.onClose(() => fail(new Error('连接已断开，传输中止')))
  })
}

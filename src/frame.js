const MAX_FRAME_SIZE = 1 << 30 // 1 GiB safety cap

// Incremental length-prefixed frame decoder. Frames may arrive split across
// many 'data' events, so the decoder keeps its own buffer between calls.
export function frameDecoder(onFrame) {
  let buf = Buffer.alloc(0)
  return (chunk) => {
    if (buf.length) buf = Buffer.concat([buf, Buffer.from(chunk)])
    else buf = Buffer.from(chunk)
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0)
      if (len > MAX_FRAME_SIZE) throw new Error('协议错误：帧大小异常')
      if (buf.length < 4 + len) break
      onFrame(buf.subarray(4, 4 + len))
      buf = buf.subarray(4 + len)
    }
  }
}

// Write a length-prefixed frame, awaiting backpressure so we never buffer an
// entire large file in memory.
function drain(stream) {
  return new Promise((resolve) => stream.once('drain', resolve))
}

export async function writeFrame(stream, payload) {
  const header = Buffer.alloc(4)
  header.writeUInt32BE(payload.length)
  if (!stream.write(header)) await drain(stream)
  if (!stream.write(payload)) await drain(stream)
}

// Frame = [type:1 byte][body]. JSON control frames use pack(); binary data
// frames (file chunks) use packBinary().
export function pack(type, json) {
  const body = Buffer.from(JSON.stringify(json), 'utf8')
  return Buffer.concat([Buffer.from([type]), body])
}

export function packBinary(type, body) {
  return Buffer.concat([Buffer.from([type]), body])
}

// A message-oriented wrapper around a duplex stream (hyperswarm connection).
// Exposes on(type, fn) for persistent handlers and once(type, timeoutMs) for
// one-shot waits. Any stream error/close rejects all pending one-shots.
export function createConnection(stream) {
  const byType = new Map()
  const pending = new Set()
  const closeHandlers = new Set()
  let closed = false

  const on = (type, fn) => {
    let set = byType.get(type)
    if (!set) {
      set = new Set()
      byType.set(type, set)
    }
    set.add(fn)
    return () => set.delete(fn)
  }

  const failAll = (err) => {
    if (closed) return
    closed = true
    for (const p of Array.from(pending)) p.settle(err)
    pending.clear()
    for (const fn of Array.from(closeHandlers)) fn(err)
    closeHandlers.clear()
  }

  const decoder = frameDecoder((frame) => {
    const type = frame[0]
    const body = frame.subarray(1)
    const set = byType.get(type)
    if (set) for (const fn of Array.from(set)) fn(body)
  })

  stream.on('data', decoder)
  stream.on('error', failAll)
  stream.on('close', () => failAll(new Error('连接已关闭')))

  const once = (type, timeoutMs) =>
    new Promise((resolve, reject) => {
      if (closed) return reject(new Error('连接已关闭'))
      let settled = false
      let timer = null
      const off = on(type, (body) => {
        if (settled) return
        settled = true
        pending.delete(p)
        if (timer) clearTimeout(timer)
        off()
        resolve(body)
      })
      const p = {
        settle: (err) => {
          if (settled) return
          settled = true
          if (timer) clearTimeout(timer)
          off()
          reject(err)
        },
      }
      pending.add(p)
      if (timeoutMs) {
        timer = setTimeout(() => {
          if (settled) return
          settled = true
          pending.delete(p)
          off()
          reject(new Error('操作超时'))
        }, timeoutMs)
      }
    })

  return {
    stream,
    on,
    once,
    onClose(fn) {
      closeHandlers.add(fn)
      return () => closeHandlers.delete(fn)
    },
    get closed() {
      return closed
    },
  }
}

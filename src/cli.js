import readline from 'node:readline/promises'
import { stdin as input, stdout as output } from 'node:process'
import fs from 'node:fs'
import path from 'node:path'
import Hyperswarm from 'hyperswarm'
import { generateRecognition, parseRecognition } from './base32.js'
import { deriveKeys } from './crypto.js'
import { createConnection } from './frame.js'
import {
  senderHandshake,
  receiverHandshake,
  sendFile,
  receiveFile,
} from './transfer.js'

const EULA_TEXT =
  '您必须仔细阅读、完全理解并同意遵守《XINGJI工作室“Quantum Engtang”许可协议》，并在下方输入框输入“我已经阅读理解并同意遵守协议，并愿意承担我使用中带来的全部法律责任”'
const EULA_URL = 'https://docs.xingjisoft.com/licenses/QuantumEngtang_EULA.html'
const EULA_CONFIRM =
  '我已经阅读理解并同意遵守协议，并愿意承担我使用中带来的全部法律责任'

const CONNECT_TIMEOUT = 120_000

const bold = (s) => `\x1b[1m${s}\x1b[0m`
const red = (s) => `\x1b[31m${s}\x1b[0m`
const dim = (s) => `\x1b[2m${s}\x1b[0m`

function cleanPath(p) {
  return p.trim().replace(/^["']|["']$/g, '')
}

function withTimeout(promise, ms, msg) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error(msg)), ms)),
  ])
}

function makeProgress() {
  let last = ''
  return (done, total) => {
    const pct = total ? ((done / total) * 100).toFixed(1) : '0.0'
    const line = `\r传输进度：${pct}% (${done} / ${total} 字节)   `
    if (line !== last) {
      process.stderr.write(line)
      last = line
    }
  }
}

async function agreeEula(rl) {
  console.log(bold(EULA_TEXT))
  console.log(EULA_URL)
  console.log('')
  while (true) {
    const ans = (await rl.question('请在下方输入框中输入确认文本并按回车：')).trim()
    if (ans === EULA_CONFIRM) return
    console.log(red('输入内容与协议要求不一致，请完整、正确地输入确认文本后重试。'))
  }
}

async function mainMenu(rl) {
  console.log('\n请选择操作：')
  console.log('  [1] 发送文件')
  console.log('  [2] 接收文件')
  while (true) {
    const a = (await rl.question('请输入 1 或 2：')).trim()
    if (a === '1') return 'send'
    if (a === '2') return 'receive'
    console.log(red('无效选择，请输入 1 或 2。'))
  }
}

function swarmConnection(swarm) {
  let settled = false
  return new Promise((resolve) => {
    swarm.on('connection', (conn) => {
      if (settled) {
        conn.destroy()
        return
      }
      settled = true
      resolve(conn)
    })
  })
}

async function runReceive(rl) {
  let dir
  while (true) {
    dir = cleanPath(await rl.question('请输入接收文件存放的目录路径：'))
    try {
      const st = await fs.promises.stat(dir)
      if (!st.isDirectory()) throw new Error('not a dir')
      break
    } catch {
      console.log(red('路径无效或不是一个目录，请重新输入。'))
    }
  }

  const { recognition, secret } = generateRecognition()
  const { topic, key } = deriveKeys(secret)

  console.log('\n' + bold('识别信息（请通过安全的渠道完整发送给对方）：'))
  console.log(bold(recognition))
  console.log(dim('该识别信息为纯字母数字，不受文本编码影响。'))

  const swarm = new Hyperswarm()
  try {
    const discovery = swarm.join(topic, { server: true, client: false })
    await discovery.flushed()

    console.log('\n正在等待对方连接（保持本窗口打开）...')
    const conn = await swarmConnection(swarm)
    console.log('已连接到对方，正在握手...')

    const wc = createConnection(conn)
    await receiverHandshake(wc, key)
    console.log('握手成功，等待接收文件...')

    const info = await receiveFile(wc, key, dir, makeProgress())
    process.stderr.write('\n')
    console.log(bold(`\n接收完成：${info.path}`))
    console.log(`文件大小：${info.size} 字节`)
    console.log(`SHA-256：${info.hash}`)
    console.log('完整性校验通过。')
  } finally {
    await swarm.destroy().catch(() => {})
  }
}

async function runSend(rl) {
  const code = cleanPath(await rl.question('请输入对方的识别信息：'))
  let secret
  try {
    secret = parseRecognition(code)
  } catch (e) {
    console.log(red(e.message))
    return
  }

  const { topic, key } = deriveKeys(secret)

  const swarm = new Hyperswarm()
  try {
    swarm.join(topic, { server: false, client: true })

    console.log('正在查找并连接对方（请确认对方已进入接收模式）...')
    const conn = await withTimeout(
      swarmConnection(swarm),
      CONNECT_TIMEOUT,
      '连接超时：请确认对方已进入接收模式且识别信息正确'
    )
    console.log('已连接到对方，正在握手...')

    const wc = createConnection(conn)
    await senderHandshake(wc, key)
    console.log('握手成功。')

    let filePath
    while (true) {
      filePath = cleanPath(await rl.question('请输入要传输的文件路径：'))
      try {
        const st = await fs.promises.stat(filePath)
        if (st.isFile()) break
        console.log(red('该路径不是一个文件，请重新输入。'))
      } catch {
        console.log(red('文件不存在，请重新输入。'))
      }
    }

    console.log('开始传输...')
    const info = await sendFile(wc, key, filePath, makeProgress())
    process.stderr.write('\n')
    console.log(bold(`\n传输完成：${path.basename(filePath)}`))
    console.log(`文件大小：${info.size} 字节`)
    console.log(`SHA-256：${info.hash}`)
    console.log('对方已确认完整性校验通过。')
  } finally {
    await swarm.destroy().catch(() => {})
  }
}

export async function main() {
  const rl = readline.createInterface({ input, output })
  try {
    await agreeEula(rl)
    const choice = await mainMenu(rl)
    if (choice === 'send') await runSend(rl)
    else await runReceive(rl)
  } finally {
    rl.close()
  }
}

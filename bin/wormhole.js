#!/usr/bin/env node
import { main } from '../src/cli.js'

main().catch((err) => {
  process.stderr.write(`\x1b[31m错误：${err && err.message ? err.message : err}\x1b[0m\n`)
  process.exit(1)
})

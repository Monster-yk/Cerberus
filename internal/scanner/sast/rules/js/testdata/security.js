const crypto = require('crypto')
const child_process = require('child_process')
const https = require('https')
const jwt = require('jsonwebtoken')
const cors = require('cors')
const session = require('express-session')
const yaml = require('js-yaml')
const vm = require('vm')

function evals(code) {
  // ruleid: js.eval-dynamic
  eval(code)
  // ok: js.eval-dynamic
  eval("1 + 2")
  // ruleid: js.new-function
  const f = new Function('a', code)
  // ok: js.new-function
  const g = new Function("return 1")
  return [f, g]
}

function shells(cmd) {
  // ruleid: js.child-process-shell
  child_process.exec(cmd)
  // ok: js.child-process-shell
  child_process.exec("ls -la")
  // ruleid: js.spawn-shell-true
  child_process.spawn('sh', ['-c', cmd], { cwd: '/tmp', shell: true })
  // ok: js.spawn-shell-true
  child_process.spawn('ls', ['-la'], { cwd: '/tmp' })
}

function hashes(data) {
  // ruleid: js.weak-hash
  crypto.createHash('md5').update(data)
  // ok: js.weak-hash
  crypto.createHash('sha256').update(data)
  // ruleid: js.weak-cipher
  crypto.createCipheriv('des-ede3-cbc', key, iv)
  // ok: js.weak-cipher
  crypto.createCipheriv('aes-256-gcm', key, iv)
  // ruleid: js.deprecated-create-cipher
  crypto.createCipher('aes-256-cbc', 'pw')
}

function tokens() {
  let token
  // ruleid: js.insecure-random
  token = Math.random()
  let jitter
  // ok: js.insecure-random
  jitter = Math.random()
  return [token, jitter]
}

function jwts(t, payload) {
  // ruleid: js.jwt-none-algorithm
  jwt.verify(t, key, { algorithms: ['HS256', 'none'] })
  // ok: js.jwt-none-algorithm
  jwt.verify(t, key, { algorithms: ['HS256'] })
  // ruleid: js.jwt-decode-without-verify
  const claims = jwt.decode(t)
  // ruleid: js.jwt-hardcoded-secret
  jwt.sign(payload, 'super-secret-value')
  // ok: js.jwt-hardcoded-secret
  jwt.sign(payload, process.env.JWT_SECRET)
  return claims
}

function tls() {
  // ruleid: js.tls-reject-unauthorized
  const agent = new https.Agent({ keepAlive: true, rejectUnauthorized: false })
  // ok: js.tls-reject-unauthorized
  const ok = new https.Agent({ keepAlive: true })
  return [agent, ok]
}

function web(app, res) {
  // ruleid: js.cookie-insecure
  res.cookie('sid', 'v', { httpOnly: false })
  // ok: js.cookie-insecure
  res.cookie('sid', 'v', { httpOnly: true, secure: true })
  // ruleid: js.cors-wildcard-credentials
  app.use(cors({ origin: true, credentials: true }))
  // ok: js.cors-wildcard-credentials
  app.use(cors({ origin: 'https://app.example.com' }))
  // ruleid: js.express-no-helmet-xpoweredby
  app.enable('x-powered-by')
  // ruleid: js.session-hardcoded-secret
  app.use(session({ resave: false, secret: 'keyboard cat' }))
  // ok: js.session-hardcoded-secret
  app.use(session({ resave: false, secret: process.env.SESSION_SECRET }))
}

function dom(el, html) {
  // ruleid: js.inner-html-assignment
  el.innerHTML = html
  // ok: js.inner-html-assignment
  el.innerHTML = '<b>static</b>'
  // ok: js.inner-html-assignment
  el.innerHTML = DOMPurify.sanitize(html)
  // ruleid: js.postmessage-wildcard
  window.parent.postMessage(html, '*')
  // ok: js.postmessage-wildcard
  window.parent.postMessage(html, 'https://app.example.com')
}

function misc(s, n) {
  // ruleid: js.unsafe-yaml-load
  yaml.unsafeLoad(s)
  // ok: js.unsafe-yaml-load
  yaml.load(s)
  // ruleid: js.buffer-noassert
  const b = new Buffer(n)
  // ok: js.buffer-noassert
  const c = Buffer.alloc(n)
  // ruleid: js.vm-sandbox
  vm.runInNewContext(s, {})
  // ruleid: js.unsafe-regexp-construct
  const re = new RegExp(s)
  // ok: js.unsafe-regexp-construct
  const re2 = new RegExp("^a+$")
  return [b, c, re, re2]
}

function creds(db, id) {
  let password
  // ruleid: js.hardcoded-credentials
  password = "hunter2hunter2"
  // ok: js.hardcoded-credentials
  password = process.env.DB_PASSWORD
  // ruleid: js.sql-template-concat
  db.query(`SELECT * FROM t WHERE id = ${id}`)
  // ok: js.sql-template-concat
  db.query('SELECT * FROM t WHERE id = $1', [id])
  return password
}

function merge(dst, src) {
  for (const k in src) {
    for (const j in src[k]) {
      // ruleid: js.prototype-pollution-merge
      dst[k][j] = src[k][j]
    }
  }
}

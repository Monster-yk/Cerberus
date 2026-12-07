const express = require('express')
const { exec, execFile } = require('child_process')
const fs = require('fs')
const path = require('path')
const axios = require('axios')
const app = express()

app.get('/user', (req, res) => {
  const id = req.query.id
  // ruleid: js.sql-injection
  db.query('SELECT * FROM users WHERE id = ' + id)
  // ok: js.sql-injection
  db.query('SELECT * FROM users WHERE id = $1', [id])
  // ok: js.sql-injection
  db.query('SELECT * FROM users WHERE id = ' + parseInt(id))
})

app.post('/login', async (req, res) => {
  // ruleid: js.nosql-injection
  const u = await users.findOne(req.body)
  // ok: js.nosql-injection
  const v = await users.findOne({ name: String(req.body.name) })
  res.json({ u, v })
})

app.get('/ping', (req, res) => {
  const host = req.query.host
  // ruleid: js.command-injection
  exec('ping -c 1 ' + host)
  // ok: js.command-injection
  execFile('ping', ['-c', '1', 'example.com'])
})

app.post('/calc', (req, res) => {
  // ruleid: js.code-injection
  const out = eval(req.body.expr)
  // ok: js.code-injection
  const fixed = eval('1 + 1')
  res.json({ out, fixed })
})

app.get('/hello', (req, res) => {
  const name = req.query.name
  // ruleid: js.reflected-xss
  res.send('<h1>Hello ' + name + '</h1>')
  // ok: js.reflected-xss
  res.send('<h1>Hello ' + escapeHtml(name) + '</h1>')
})

app.get('/file', (req, res) => {
  // ruleid: js.path-traversal
  const data = fs.readFileSync('/srv/files/' + req.query.name)
  // ok: js.path-traversal
  const safe = fs.readFileSync(path.join('/srv/files', path.basename(req.query.name)))
  res.json({ data, safe })
})

app.get('/proxy', async (req, res) => {
  const target = req.query.url
  // ruleid: js.ssrf
  const r = await axios.get(target)
  // ok: js.ssrf
  const s = await axios.get('https://api.example.com/status')
  res.json({ r, s })
})

app.get('/go', (req, res) => {
  // ruleid: js.open-redirect
  res.redirect(req.query.next)
  // ok: js.open-redirect
  res.redirect('/home')
})

app.get('/search', (req, res) => {
  // ruleid: js.regex-injection
  const re = new RegExp(req.query.q)
  // ok: js.regex-injection
  const re2 = new RegExp(escapeRegExp(req.query.q))
  res.json({ re, re2 })
})

app.post('/restore', (req, res) => {
  const serialize = require('node-serialize')
  // ruleid: js.unsafe-deserialization
  const obj = serialize.unserialize(req.body.state)
  res.json(obj)
})

app.post('/render', (req, res) => {
  const ejs = require('ejs')
  // ruleid: js.template-injection
  const html = ejs.render(req.body.tpl, {})
  // ok: js.template-injection
  const html2 = ejs.render('<p><%= name %></p>', { name: req.body.name })
  res.json({ html, html2 })
})

app.get('/log', (req, res) => {
  // ruleid: js.log-injection
  console.log(req.query.msg)
  // ok: js.log-injection
  console.log(req.query.msg.replace(/[\r\n]/g, ''))
})

app.get('/lang', (req, res) => {
  // ruleid: js.header-injection
  res.setHeader('Content-Language', req.query.lang)
  // ok: js.header-injection
  res.setHeader('Content-Language', 'en')
})

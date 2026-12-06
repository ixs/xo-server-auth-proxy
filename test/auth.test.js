'use strict'

const assert = require('node:assert/strict')
const http = require('node:http')
const { test } = require('node:test')
const { pathToFileURL } = require('node:url')
const Ajv = require('ajv')
const { Passport } = require('passport')
const { configurationSchema, default: createPlugin } = require('..')

function harness() {
  const state = { merge: false, registrations: [], strategies: [], unregistered: 0 }
  const passport = new Passport()
  const xo = {
    config: { get: key => key === 'authentication.mergeProvidersUsers' ? state.merge : undefined },
    registerPassportStrategy(strategy, options) {
      state.strategies.push({ strategy, options })
      passport.use(options.name, strategy)
      return () => {
        state.unregistered++
        passport.unuse(options.name)
      }
    },
    async registerUser2(provider, identity) {
      state.registrations.push({ provider, identity })
      if (state.error) throw state.error
      return { id: 'xo-1' }
    },
  }
  return { plugin: createPlugin({ xo }), state, passport }
}

function request(address = '127.0.0.1', headers = ['X-Remote-User', 'subject@issuer.test']) {
  return { socket: { remoteAddress: address }, rawHeaders: headers }
}

function setup(h, options = {}) {
  h.plugin.configure({ trustedProxyAddress: '127.0.0.1', ...options })
  h.plugin.load()
}

test('registers a Passport strategy and binds the identity to the proxy provider', async () => {
  const h = harness()
  setup(h)
  assert.deepEqual(h.state.strategies[0].options, { name: 'proxy', label: 'Trusted proxy' })
  assert.deepEqual(await h.plugin.authenticate(request()), { id: 'xo-1' })
  assert.deepEqual(h.state.registrations, [{
    provider: 'proxy',
    identity: { user: { id: 'subject@issuer.test', name: 'subject@issuer.test' } },
  }])
  h.plugin.unload()
  assert.equal(h.state.unregistered, 1)
})

test('only accepts the immediate configured TCP peer, including IPv4-mapped IPv6', async () => {
  const h = harness()
  setup(h)
  await h.plugin.authenticate(request('::ffff:127.0.0.1'))
  for (const address of ['127.0.0.2', '::1', undefined]) {
    const req = request()
    req.socket.remoteAddress = address
    await assert.rejects(h.plugin.authenticate(req), /untrusted peer/)
  }
  assert.equal(h.state.registrations.length, 1)
})

test('rejects missing, duplicate, malformed and ambiguous identity headers', async () => {
  const h = harness()
  setup(h)
  for (const headers of [
    [],
    ['X-Remote-User', 'one', 'x-remote-user', 'two'],
    ['X-Remote-User', ''],
    ['X-Remote-User', ' user'],
    ['X-Remote-User', 'one,two'],
    ['X-Remote-User', 'one\n'],
  ]) {
    await assert.rejects(h.plugin.authenticate(request('127.0.0.1', headers)))
  }
  await assert.rejects(h.plugin.authenticate({ socket: { remoteAddress: '127.0.0.1' } }), /Raw request headers/)
  assert.equal(h.state.registrations.length, 0)
})

test('decodes an explicitly configured base64url username claim', async () => {
  const h = harness()
  setup(h, { usernameHeader: 'OIDC_CLAIM_preferred_username', usernameEncoding: 'base64url' })
  const headers = ['X-Remote-User', 'stable@issuer', 'OIDC_CLAIM_preferred_username', Buffer.from('Zoë').toString('base64url')]
  await h.plugin.authenticate(request('127.0.0.1', headers))
  assert.deepEqual(h.state.registrations[0].identity.user, { id: 'stable@issuer', name: 'Zoë' })

  for (const value of ['abc=', 'a', '_w', 'IA']) {
    headers[3] = value
    await assert.rejects(h.plugin.authenticate(request('127.0.0.1', headers)))
  }
  await assert.rejects(h.plugin.authenticate(request()), /Invalid OIDC_CLAIM_preferred_username/)
  assert.equal(h.state.registrations.length, 1)
})

test('requires XO automatic provider merging to be disabled', async () => {
  const h = harness()
  h.plugin.configure({ trustedProxyAddress: '127.0.0.1' })
  h.state.merge = true
  assert.throws(() => h.plugin.load(), /mergeProvidersUsers/)
  assert.equal(h.state.strategies.length, 0)
  h.state.merge = false
  h.plugin.load()
  h.state.merge = true
  await assert.rejects(h.plugin.authenticate(request()), /mergeProvidersUsers/)
  assert.equal(h.state.registrations.length, 0)
})

test('propagates XO registration failures and preserves configuration on invalid updates', async () => {
  const h = harness()
  setup(h)
  const error = new Error('User with name already exists')
  h.state.error = error
  await assert.rejects(h.plugin.authenticate(request()), caught => caught === error)
  assert.throws(() => h.plugin.configure({ trustedProxyAddress: 'hostname' }), /IPv4 or IPv6/)
  assert.throws(() => h.plugin.configure({ trustedProxyAddress: '127.0.0.1', identityHeader: 'bad header' }), /header name/)
  assert.throws(() => h.plugin.configure({ trustedProxyAddress: '127.0.0.1', usernameEncoding: 'base64url' }), /requires usernameHeader/)
  h.state.error = undefined
  await h.plugin.authenticate(request())
  assert.equal(h.state.registrations.length, 2)
})

test('applies valid configuration updates to the loaded strategy', async () => {
  const h = harness()
  setup(h)
  h.plugin.configure({ trustedProxyAddress: '127.0.0.2', identityHeader: 'X-Identity' })
  await assert.rejects(h.plugin.authenticate(request()), /untrusted peer/)
  await h.plugin.authenticate(request('127.0.0.2', ['X-Identity', 'new-subject']))
  assert.equal(h.state.strategies.length, 1)
  assert.equal(h.state.registrations[0].identity.user.id, 'new-subject')
})

test('passes a real HTTP request through Passport, rejecting duplicate headers', async t => {
  const h = harness()
  setup(h)
  const server = http.createServer((req, res) => {
    h.passport.authenticate('proxy', (err, user) => {
      res.statusCode = err ? 403 : 200
      res.end(err ? err.message : user.id)
    })(req, res, () => res.end('unexpected next'))
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const port = server.address().port
  const send = headers => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, headers }, res => {
      let body = ''
      res.on('data', chunk => { body += chunk })
      res.on('end', () => resolve({ status: res.statusCode, body }))
    })
    req.on('error', reject)
    req.end()
  })
  assert.deepEqual(await send({ 'X-Remote-User': 'subject@issuer' }), { status: 200, body: 'xo-1' })
  const rejected = await send({ 'X-Remote-User': ['one', 'two'] })
  assert.equal(rejected.status, 403)
  assert.match(rejected.body, /Duplicate/)
  assert.equal(h.state.registrations.length, 1)
})

test('configuration schema and CommonJS loader work with XO', async () => {
  const validate = new Ajv({ strict: true, useDefaults: true }).compile(configurationSchema)
  const config = { trustedProxyAddress: '127.0.0.1' }
  assert.equal(validate(config), true)
  assert.equal(config.identityHeader, 'X-Remote-User')
  assert.equal(config.usernameEncoding, 'plain')
  assert.equal(validate({}), false)
  const imported = (await import(pathToFileURL(require.resolve('..')).href)).default
  assert.equal(typeof imported.default, 'function')
  assert.equal(imported.configurationSchema, configurationSchema)
})

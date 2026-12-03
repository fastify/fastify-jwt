'use strict'

const { test, mock } = require('node:test')
const { generateKeyPairSync } = require('node:crypto')
const Fastify = require('fastify')
const fastJwt = require('fast-jwt')
const { createSigner, TokenError } = fastJwt
const jwt = require('..')

const secret = 'cache-and-fast-path-secret'

test('reply.jwtSign supports callback mode with dynamic secret functions and caches signers', async function (t) {
  const fastify = Fastify()
  t.after(() => fastify.close())

  let signKeyCalls = 0
  await fastify.register(jwt, {
    secret: {
      private: async function () {
        signKeyCalls += 1
        return secret
      },
      public: secret
    }
  })

  fastify.post('/sign-callback', function (_request, reply) {
    reply.jwtSign({ role: 'callback' }, function (err, token) {
      if (err) return reply.send(err)
      reply.send({ token })
    })
  })

  fastify.post('/sign-promise', async function (_request, reply) {
    return { token: await reply.jwtSign({ role: 'promise' }) }
  })

  fastify.post('/sign-override', async function (_request, reply) {
    return { token: await reply.jwtSign({ role: 'override' }, { iss: 'custom-iss' }) }
  })

  await fastify.ready()

  const cbRes1 = await fastify.inject({ method: 'POST', url: '/sign-callback' })
  t.assert.strictEqual(cbRes1.statusCode, 200)
  t.assert.strictEqual(fastify.jwt.verify(cbRes1.json().token).role, 'callback')

  const cbRes2 = await fastify.inject({ method: 'POST', url: '/sign-callback' })
  t.assert.strictEqual(cbRes2.statusCode, 200)
  t.assert.strictEqual(fastify.jwt.verify(cbRes2.json().token).role, 'callback')

  const promiseRes = await fastify.inject({ method: 'POST', url: '/sign-promise' })
  t.assert.strictEqual(promiseRes.statusCode, 200)
  t.assert.strictEqual(fastify.jwt.verify(promiseRes.json().token).role, 'promise')

  const overrideRes = await fastify.inject({ method: 'POST', url: '/sign-override' })
  t.assert.strictEqual(overrideRes.statusCode, 200)
  const overrideDecoded = fastify.jwt.verify(overrideRes.json().token)
  t.assert.strictEqual(overrideDecoded.role, 'override')
  t.assert.strictEqual(overrideDecoded.iss, 'custom-iss')

  t.assert.strictEqual(signKeyCalls, 4)
})

test('dynamic signer and verifier caches handle Buffer keys, empty keys, async option keys, and FIFO eviction', async function (t) {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  })

  const bufferSecret = Buffer.from('buffer-secret-value')
  let signSecret = bufferSecret
  let verifySecret = bufferSecret

  const fastify = Fastify()
  t.after(() => fastify.close())

  await fastify.register(jwt, {
    secret: {
      private: (_request, _payload, cb) => cb(null, signSecret),
      public: (_request, _token, cb) => cb(null, verifySecret)
    }
  })

  fastify.post('/sign', (_request, reply) => reply.jwtSign({ ok: true }))
  fastify.get('/verify', request => request.jwtVerify())

  await fastify.ready()

  // Buffer key caching (> 1 request with Buffer)
  const bufSign1 = await fastify.inject({ method: 'POST', url: '/sign' })
  const bufSign2 = await fastify.inject({ method: 'POST', url: '/sign' })
  t.assert.strictEqual(bufSign1.statusCode, 200)
  t.assert.strictEqual(bufSign2.statusCode, 200)

  const bufVerify1 = await fastify.inject({
    method: 'GET',
    url: '/verify',
    headers: { authorization: `Bearer ${bufSign1.body}` }
  })
  const bufVerify2 = await fastify.inject({
    method: 'GET',
    url: '/verify',
    headers: { authorization: `Bearer ${bufSign2.body}` }
  })
  t.assert.strictEqual(bufVerify1.json().ok, true)
  t.assert.strictEqual(bufVerify2.json().ok, true)

  // Empty string / Buffer / null keys bypass cache and fail cleanly
  for (const emptyKey of ['', Buffer.alloc(0), null]) {
    signSecret = emptyKey
    const badSign = await fastify.inject({ method: 'POST', url: '/sign' })
    t.assert.strictEqual(badSign.statusCode, 500)

    verifySecret = emptyKey
    const badVerify = await fastify.inject({
      method: 'GET',
      url: '/verify',
      headers: { authorization: `Bearer ${bufSign1.body}` }
    })
    t.assert.strictEqual(badVerify.statusCode, Buffer.isBuffer(emptyKey) ? 401 : 500)
  }

  // Fill and exceed MAX_KEY_CACHE_SIZE (1000) in both signerCache and validatorCache
  for (let i = 0; i <= 1001; i++) {
    const key = `rotating-secret-${i}`
    signSecret = key
    verifySecret = key

    const signed = await fastify.inject({ method: 'POST', url: '/sign' })
    t.assert.strictEqual(signed.statusCode, 200)

    const verified = await fastify.inject({
      method: 'GET',
      url: '/verify',
      headers: { authorization: `Bearer ${signed.body}` }
    })
    t.assert.strictEqual(verified.statusCode, 200)
    t.assert.strictEqual(verified.json().ok, true)
  }

  // Static secret overridden by async sign.key / verify.key option functions
  const appOptionFn = Fastify()
  t.after(() => appOptionFn.close())

  await appOptionFn.register(jwt, {
    secret: { private: privateKey, public: publicKey },
    sign: { algorithm: 'RS256', key: async () => privateKey },
    verify: { algorithms: ['RS256'], key: async () => publicKey }
  })

  appOptionFn.post('/sign-cb', (_request, reply) => {
    reply.jwtSign({ via: 'option-fn-cb' }, (err, token) => {
      if (err) return reply.send(err)
      reply.send({ token })
    })
  })
  appOptionFn.get('/verify', request => request.jwtVerify())

  await appOptionFn.ready()

  const optSign = await appOptionFn.inject({ method: 'POST', url: '/sign-cb' })
  t.assert.strictEqual(optSign.statusCode, 200)
  const optVerify = await appOptionFn.inject({
    method: 'GET',
    url: '/verify',
    headers: { authorization: `Bearer ${optSign.json().token}` }
  })
  t.assert.strictEqual(optVerify.statusCode, 200)
  t.assert.strictEqual(optVerify.json().via, 'option-fn-cb')

  // Dynamic secret function paired with global empty string verify.key skips cache
  const emptyKeyOptApp = Fastify()
  t.after(() => emptyKeyOptApp.close())
  await emptyKeyOptApp.register(jwt, {
    secret: async () => secret,
    verify: { algorithms: ['none'], key: '' }
  })
  emptyKeyOptApp.get('/verify', request => request.jwtVerify())
  await emptyKeyOptApp.ready()

  const unsignedTok = createSigner({ algorithm: 'none' })({ sub: 'anon' })
  const emptyKeyRes = await emptyKeyOptApp.inject({
    method: 'GET',
    url: '/verify',
    headers: { authorization: `Bearer ${unsignedTok}` }
  })
  t.assert.strictEqual(emptyKeyRes.statusCode, 200)
  t.assert.strictEqual(emptyKeyRes.json().sub, 'anon')
})

test('static fast paths handle payload errors, callbacks, lookupToken, verify errors, and trusted hooks', async function (t) {
  const fastify = Fastify()
  t.after(() => fastify.close())

  let trustResult = true
  let trustMode = 'sync'
  let extractedToken = null

  await fastify.register(jwt, {
    secret,
    verify: {
      extractToken: request => extractedToken ?? request.headers.authorization?.replace(/^Bearer\s+/i, '')
    },
    trusted: async function (_request, payload) {
      if (trustMode === 'sync-throw') {
        throw new Error('sync trust boom')
      }
      if (trustMode === 'reject') {
        return Promise.reject(new Error('async trust boom'))
      }
      return trustResult
    }
  })

  // Also test synchronous trusted return in both fast path and slow path
  const syncTrustedApp = Fastify()
  t.after(() => syncTrustedApp.close())
  let syncTrustShouldThrow = false
  let syncTrustValue = true

  await syncTrustedApp.register(jwt, {
    secret,
    trusted: () => {
      if (syncTrustShouldThrow) {
        throw new Error('sync trusted boom')
      }
      return syncTrustValue
    }
  })

  syncTrustedApp.post('/sign-empty-promise', (_req, reply) => reply.jwtSign(null))
  syncTrustedApp.post('/sign-bad-promise', (_req, reply) => reply.jwtSign('not-an-object'))
  syncTrustedApp.post('/sign-empty-cb', (_req, reply) => {
    reply.jwtSign(null, (err, token) => reply.send(err || { token }))
  })
  syncTrustedApp.post('/sign-bad-cb', (_req, reply) => {
    reply.jwtSign('not-an-object', (err, token) => reply.send(err || { token }))
  })
  syncTrustedApp.post('/sign-local-bad', (_req, reply) => reply.jwtSign('not-an-object', { iss: 'foo' }))

  syncTrustedApp.get('/verify-promise', request => request.jwtVerify())
  syncTrustedApp.get('/verify-cb', (request, reply) => {
    request.jwtVerify((err, user) => reply.send(err || user))
  })
  syncTrustedApp.get('/verify-local-options', request => request.jwtVerify({ verify: {} }))

  await syncTrustedApp.ready()

  // reply.jwtSign fast-path error handling (Promise and callback)
  for (const url of ['/sign-empty-promise', '/sign-bad-promise', '/sign-local-bad']) {
    const res = await syncTrustedApp.inject({ method: 'POST', url })
    t.assert.strictEqual(res.statusCode, 500)
  }
  const emptyCb = await syncTrustedApp.inject({ method: 'POST', url: '/sign-empty-cb' })
  t.assert.strictEqual(emptyCb.json().message, 'jwtSign requires a payload')

  const badCb = await syncTrustedApp.inject({ method: 'POST', url: '/sign-bad-cb' })
  t.assert.strictEqual(badCb.json().code, TokenError.codes.invalidType)

  // Public lookupToken API
  const validToken = syncTrustedApp.jwt.sign({ sub: 'alice' })
  t.assert.strictEqual(
    syncTrustedApp.jwt.lookupToken({ headers: { authorization: `Bearer ${validToken}` } }),
    validToken
  )
  t.assert.throws(() => syncTrustedApp.jwt.lookupToken(), /missing request/)

  // Sync trusted fast path & slow path (Promise and callback)
  for (const url of ['/verify-promise', '/verify-cb', '/verify-local-options']) {
    const res = await syncTrustedApp.inject({
      method: 'GET',
      url,
      headers: { authorization: `Bearer ${validToken}` }
    })
    t.assert.strictEqual(res.statusCode, 200)
    t.assert.strictEqual(res.json().sub, 'alice')
  }

  // Sync trusted false in callback mode
  syncTrustValue = false
  const untrustedCb = await syncTrustedApp.inject({
    method: 'GET',
    url: '/verify-cb',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(untrustedCb.statusCode, 401)
  t.assert.strictEqual(untrustedCb.json().code, 'FST_JWT_AUTHORIZATION_TOKEN_UNTRUSTED')

  // Sync trusted throw in Promise and callback mode
  syncTrustValue = true
  syncTrustShouldThrow = true
  for (const url of ['/verify-promise', '/verify-cb']) {
    const res = await syncTrustedApp.inject({
      method: 'GET',
      url,
      headers: { authorization: `Bearer ${validToken}` }
    })
    t.assert.strictEqual(res.statusCode, 500)
    t.assert.strictEqual(res.json().message, 'sync trusted boom')
  }

  // Callback lookup & verify errors on static fast path
  const missingAuthCb = await syncTrustedApp.inject({ method: 'GET', url: '/verify-cb' })
  t.assert.strictEqual(missingAuthCb.statusCode, 401)

  const malformedCb = await syncTrustedApp.inject({
    method: 'GET',
    url: '/verify-cb',
    headers: { authorization: 'Bearer 1.2.3' }
  })
  t.assert.strictEqual(malformedCb.statusCode, 401)
  t.assert.strictEqual(malformedCb.json().code, 'FST_JWT_AUTHORIZATION_TOKEN_INVALID')

  // Async trusted callback & non-string extractToken / checkTyp fast path cases
  fastify.get('/verify-cb', (request, reply) => {
    request.jwtVerify((err, user) => reply.send(err || user))
  })
  fastify.get('/verify-promise', request => request.jwtVerify())
  fastify.get('/verify-local', request => request.jwtVerify({ verify: {} }))
  await fastify.ready()

  const asyncTrustedCbPass = await fastify.inject({
    method: 'GET',
    url: '/verify-cb',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(asyncTrustedCbPass.statusCode, 200)

  const asyncTrustedLocalPass = await fastify.inject({
    method: 'GET',
    url: '/verify-local',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(asyncTrustedLocalPass.statusCode, 200)

  trustResult = false
  const asyncTrustedCbFail = await fastify.inject({
    method: 'GET',
    url: '/verify-cb',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(asyncTrustedCbFail.statusCode, 401)

  trustMode = 'reject'
  const asyncTrustedCbReject = await fastify.inject({
    method: 'GET',
    url: '/verify-cb',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(asyncTrustedCbReject.statusCode, 500)

  // Non-string token from custom extractToken maps invalidType to 401 invalid token
  trustMode = 'sync'
  trustResult = true
  extractedToken = 12345
  const nonStringTokenRes = await fastify.inject({ method: 'GET', url: '/verify-promise' })
  t.assert.strictEqual(nonStringTokenRes.statusCode, 401)
  t.assert.strictEqual(nonStringTokenRes.json().code, 'FST_JWT_AUTHORIZATION_TOKEN_INVALID')
  extractedToken = null

  // verify.checkTyp preserves FAST_JWT_INVALID_TYPE on fast path
  const checkTypApp = Fastify()
  t.after(() => checkTypApp.close())
  await checkTypApp.register(jwt, {
    secret,
    verify: { checkTyp: 'JWT' }
  })
  checkTypApp.get('/verify', request => request.jwtVerify())
  await checkTypApp.ready()

  const badTypToken = createSigner({ key: secret, typ: 'OTHER' })({ sub: 'bob' })
  const badTypRes = await checkTypApp.inject({
    method: 'GET',
    url: '/verify',
    headers: { authorization: `Bearer ${badTypToken}` }
  })
  t.assert.strictEqual(badTypRes.statusCode, 500)
  t.assert.strictEqual(badTypRes.json().code, TokenError.codes.invalidType)

  // Static fast-path malformed token without decode.checkTyp uses custom string message cleanly
  const customMsgApp = Fastify()
  t.after(() => customMsgApp.close())
  await customMsgApp.register(jwt, {
    secret,
    messages: { authorizationTokenInvalid: 'invalid token' }
  })
  customMsgApp.get('/verify', request => request.jwtVerify())
  await customMsgApp.ready()

  const malformedCustomRes = await customMsgApp.inject({
    method: 'GET',
    url: '/verify',
    headers: { authorization: 'Bearer 1.2.3' }
  })
  t.assert.strictEqual(malformedCustomRes.statusCode, 401)
  t.assert.strictEqual(malformedCustomRes.json().message, 'invalid token')
})

test('jwtVerify catches formatUser errors across static fast path, trusted hooks, and slow path in promise and callback modes', async function (t) {
  const customError = new Error('formatUser failed')

  // 1. Static fast path without trusted hook
  const fastPathApp = Fastify()
  t.after(() => fastPathApp.close())

  let shouldThrow = true
  await fastPathApp.register(jwt, {
    secret,
    formatUser: payload => {
      if (shouldThrow) throw customError
      return { formatted: payload.user }
    }
  })

  fastPathApp.get('/verify-promise', async request => {
    return request.jwtVerify()
  })
  fastPathApp.get('/verify-callback', (request, reply) => {
    request.jwtVerify((err, user) => {
      if (err) return reply.status(500).send({ message: err.message })
      reply.send(user)
    })
  })
  await fastPathApp.ready()

  const validToken = createSigner({ key: secret })({ user: 'alice' })

  // Promise mode fast path rejecting
  const promiseRes = await fastPathApp.inject({
    method: 'GET',
    url: '/verify-promise',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(promiseRes.statusCode, 500)
  t.assert.strictEqual(promiseRes.json().message, 'formatUser failed')

  // Callback mode fast path error
  const callbackRes = await fastPathApp.inject({
    method: 'GET',
    url: '/verify-callback',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(callbackRes.statusCode, 500)
  t.assert.strictEqual(callbackRes.json().message, 'formatUser failed')

  // Successful fast path when not throwing (covers handleSuccess resolving and calling callback)
  shouldThrow = false
  const promiseSuccessRes = await fastPathApp.inject({
    method: 'GET',
    url: '/verify-promise',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(promiseSuccessRes.statusCode, 200)
  t.assert.strictEqual(promiseSuccessRes.json().formatted, 'alice')

  const callbackSuccessRes = await fastPathApp.inject({
    method: 'GET',
    url: '/verify-callback',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(callbackSuccessRes.statusCode, 200)
  t.assert.strictEqual(callbackSuccessRes.json().formatted, 'alice')

  // 2. Static fast path with synchronous trusted hook
  const syncTrustedApp = Fastify()
  t.after(() => syncTrustedApp.close())
  shouldThrow = true
  await syncTrustedApp.register(jwt, {
    secret,
    trusted: () => true,
    formatUser: () => {
      if (shouldThrow) throw customError
      return { ok: true }
    }
  })
  syncTrustedApp.get('/verify-promise', async request => request.jwtVerify())
  syncTrustedApp.get('/verify-callback', (request, reply) => {
    request.jwtVerify((err, user) => {
      if (err) return reply.status(500).send({ message: err.message })
      reply.send(user)
    })
  })
  await syncTrustedApp.ready()

  const syncTrustedPromiseRes = await syncTrustedApp.inject({
    method: 'GET',
    url: '/verify-promise',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(syncTrustedPromiseRes.statusCode, 500)
  t.assert.strictEqual(syncTrustedPromiseRes.json().message, 'formatUser failed')

  const syncTrustedCallbackRes = await syncTrustedApp.inject({
    method: 'GET',
    url: '/verify-callback',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(syncTrustedCallbackRes.statusCode, 500)
  t.assert.strictEqual(syncTrustedCallbackRes.json().message, 'formatUser failed')

  // 3. Static fast path with async trusted hook
  const asyncTrustedApp = Fastify()
  t.after(() => asyncTrustedApp.close())
  await asyncTrustedApp.register(jwt, {
    secret,
    trusted: async () => true,
    formatUser: () => {
      throw customError
    }
  })
  asyncTrustedApp.get('/verify-promise', async request => request.jwtVerify())
  asyncTrustedApp.get('/verify-callback', (request, reply) => {
    request.jwtVerify((err, user) => {
      if (err) return reply.status(500).send({ message: err.message })
      reply.send(user)
    })
  })
  await asyncTrustedApp.ready()

  const asyncTrustedPromiseRes = await asyncTrustedApp.inject({
    method: 'GET',
    url: '/verify-promise',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(asyncTrustedPromiseRes.statusCode, 500)
  t.assert.strictEqual(asyncTrustedPromiseRes.json().message, 'formatUser failed')

  const asyncTrustedCallbackRes = await asyncTrustedApp.inject({
    method: 'GET',
    url: '/verify-callback',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(asyncTrustedCallbackRes.statusCode, 500)
  t.assert.strictEqual(asyncTrustedCallbackRes.json().message, 'formatUser failed')

  // 4. Slow path (dynamic secret or route options) with throwing formatUser
  const slowPathApp = Fastify()
  t.after(() => slowPathApp.close())
  await slowPathApp.register(jwt, {
    secret: {
      private: 'private-secret',
      public: (_req, _tok, cb) => cb(null, secret)
    },
    formatUser: () => {
      throw customError
    }
  })
  slowPathApp.get('/verify-promise', async request => request.jwtVerify())
  slowPathApp.get('/verify-callback', (request, reply) => {
    request.jwtVerify((err, user) => {
      if (err) return reply.status(500).send({ message: err.message })
      reply.send(user)
    })
  })
  await slowPathApp.ready()

  const slowPromiseRes = await slowPathApp.inject({
    method: 'GET',
    url: '/verify-promise',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(slowPromiseRes.statusCode, 500)
  t.assert.strictEqual(slowPromiseRes.json().message, 'formatUser failed')

  const slowCallbackRes = await slowPathApp.inject({
    method: 'GET',
    url: '/verify-callback',
    headers: { authorization: `Bearer ${validToken}` }
  })
  t.assert.strictEqual(slowCallbackRes.statusCode, 500)
  t.assert.strictEqual(slowCallbackRes.json().message, 'formatUser failed')
})

test('static secret: counts createSigner calls to verify global signer is reused without recompilation', async function (t) {
  const createSignerMock = mock.method(fastJwt, 'createSigner')
  delete require.cache[require.resolve('..')]
  const freshJwt = require('..')

  t.after(() => {
    createSignerMock.mock.restore()
    delete require.cache[require.resolve('..')]
  })

  const fastify = Fastify()
  t.after(() => fastify.close())

  await fastify.register(freshJwt, { secret })
  t.assert.strictEqual(createSignerMock.mock.callCount(), 1, 'createSigner called once at plugin registration')

  fastify.get('/sign-promise', async function (_request, reply) {
    const token = await reply.jwtSign({ user: 'alice' })
    return { token }
  })

  fastify.get('/sign-callback', function (_request, reply) {
    reply.jwtSign({ user: 'bob' }, function (err, token) {
      if (err) return reply.send(err)
      reply.send({ token })
    })
  })

  fastify.get('/sign-custom', async function (_request, reply) {
    const token = await reply.jwtSign({ user: 'charlie' }, { sign: { jti: 'custom-123' } })
    return { token }
  })

  await fastify.ready()

  // Multiple promise-mode calls without per-call options reuse the global signer
  await fastify.inject({ method: 'GET', url: '/sign-promise' })
  await fastify.inject({ method: 'GET', url: '/sign-promise' })
  t.assert.strictEqual(createSignerMock.mock.callCount(), 1, 'no additional createSigner calls for promise mode')

  // Multiple callback-mode calls without per-call options reuse the global signer
  await fastify.inject({ method: 'GET', url: '/sign-callback' })
  await fastify.inject({ method: 'GET', url: '/sign-callback' })
  t.assert.strictEqual(createSignerMock.mock.callCount(), 1, 'no additional createSigner calls for callback mode')

  // Custom per-call options create a new signer for that specific request
  await fastify.inject({ method: 'GET', url: '/sign-custom' })
  t.assert.strictEqual(createSignerMock.mock.callCount(), 2, 'createSigner called once for custom options')
})

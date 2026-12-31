'use strict'

const { test } = require('node:test')
const Fastify = require('fastify')
const jwt = require('..')
const { createSigner } = require('fast-jwt')

test('Async key provider should be resolved internally', async function (t) {
  const fastify = Fastify()
  fastify.register(jwt, {
    secret: {
      private: 'supersecret',
      public: async () => Promise.resolve('supersecret')
    },
    verify: {
      extractToken: (request) => request.headers.jwt,
      key: () => Promise.resolve('supersecret')
    }
  })
  fastify.get('/', async function (request, reply) {
    const token = await reply.jwtSign({ user: 'test' })
    request.headers.jwt = token
    await request.jwtVerify()
    return reply.send(request.user)
  })
  const response = await fastify.inject({
    method: 'get',
    url: '/',
    headers: {
      jwt: 'supersecret'
    }
  })
  t.assert.ok(response)
  t.assert.strictEqual(response.json().user, 'test')
})

test('Async key provider errors should be resolved internally', async function (t) {
  const fastify = Fastify()
  fastify.register(jwt, {
    secret: {
      public: async () => Promise.resolve('key used per request, false not allowed')
    },
    verify: {
      extractToken: (request) => request.headers.jwt,
      key: () => Promise.resolve('key not used')
    }
  })
  fastify.get('/', async function (request, reply) {
    const signSync = createSigner({ key: 'invalid signature error' })
    request.headers.jwt = signSync({ sub: '1234567890', name: 'John Doe', iat: 1516239022 })
    // call to local verifier without cache
    await request.jwtVerify()
    return reply.send(typeof request.user.then)
  })
  const response = await fastify.inject({
    method: 'get',
    url: '/'
  })

  t.assert.strictEqual(response.statusCode, 401)
})

test('Async key provider should be resolved internally with cache', async function (t) {
  const fastify = Fastify()
  fastify.register(jwt, {
    secret: {
      private: 'this secret reused from cache',
      public: async () => false
    },
    verify: {
      extractToken: (request) => request.headers.jwt,
      key: () => Promise.resolve('this secret reused from cache')
    }
  })
  fastify.get('/', async function (request, reply) {
    const signSync = createSigner({ key: 'this secret reused from cache' })
    request.headers.jwt = signSync({ sub: '1234567890', name: 'John Doe', iat: 1516239022 })
    await new Promise((resolve, reject) => request.jwtVerify((err, payload) => {
      if (err) {
        reject(err)
        return
      }
      resolve(payload)
    }))
    await new Promise((resolve, reject) => request.jwtVerify((err, payload) => {
      if (err) {
        reject(err)
        return
      }
      resolve(payload)
    }))
    return reply.send(request.user)
  })
  const response = await fastify.inject({
    method: 'get',
    url: '/'
  })
  t.assert.strictEqual(response.statusCode, 200)
  t.assert.strictEqual(response.json().name, 'John Doe')
})

test('Async key provider errors should be resolved internally with cache', async function (t) {
  const fastify = Fastify()
  fastify.register(jwt, {
    secret: {
      public: async () => false
    },
    verify: {
      extractToken: (request) => request.headers.jwt,
      key: () => Promise.resolve('this secret reused from cache')
    }
  })
  fastify.get('/', async function (request, reply) {
    const signSync = createSigner({ key: 'invalid signature error' })
    request.headers.jwt = signSync({ sub: '1234567890', name: 'John Doe', iat: 1516239022 })
    // request.headers.jwt =
    //   'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
    // call to plugin root level verifier
    await new Promise((resolve, reject) => request.jwtVerify((err, payload) => {
      if (err) {
        reject(err)
        return
      }
      resolve(payload)
    }))
    return reply.send(typeof request.user.then)
  })
  const response = await fastify.inject({
    method: 'get',
    url: '/'
  })

  t.assert.strictEqual(response.statusCode, 401)
})

function callbackResult (fn) {
  return new Promise((resolve) => {
    let calls = 0
    fn((err, result) => {
      calls++
      // let a second, unexpected call surface before resolving
      setImmediate(() => resolve({ err, result, calls }))
    })
  })
}

test('fastify.jwt.sign and verify deliver static key errors to the callback', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, { secret: 'supersecret' }).ready()
  t.after(() => fastify.close())

  const token = fastify.jwt.sign({ exp: 1 })
  const failures = [
    [cb => fastify.jwt.sign({ exp: -1 }, cb), 'FAST_JWT_INVALID_CLAIM_VALUE'],
    [cb => fastify.jwt.verify(token, cb), 'FAST_JWT_EXPIRED'],
    [cb => fastify.jwt.sign({ foo: 'bar' }, { jti: 42 }, cb), 'FAST_JWT_INVALID_OPTION'],
    [cb => fastify.jwt.verify(token, { requiredClaims: 'sub' }, cb), 'FAST_JWT_INVALID_OPTION']
  ]

  for (const [run, code] of failures) {
    const { err, result, calls } = await callbackResult(run)
    t.assert.strictEqual(err.code, code)
    t.assert.strictEqual(result, undefined)
    t.assert.strictEqual(calls, 1)
  }
})

test('fastify.jwt.sign does not catch errors thrown by the callback', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, { secret: 'supersecret' }).ready()
  t.after(() => fastify.close())

  const callbackError = new Error('callback failed')
  const callback = t.mock.fn(() => { throw callbackError })
  t.assert.throws(() => fastify.jwt.sign({ foo: 'bar' }, callback), error => error === callbackError)
  t.assert.strictEqual(callback.mock.callCount(), 1)
})

test('fastify.jwt.sign and verify deliver async key results to the callback', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, { secret: 'supersecret' }).ready()
  const key = async () => 'supersecret'

  const signed = await callbackResult(cb => fastify.jwt.sign({ foo: 'bar' }, { key }, cb))
  t.assert.strictEqual(signed.err, null)
  t.assert.strictEqual(typeof signed.result, 'string')
  t.assert.strictEqual(signed.calls, 1)

  const verified = await callbackResult(cb => fastify.jwt.verify(signed.result, { key }, cb))
  t.assert.strictEqual(verified.err, null)
  t.assert.strictEqual(verified.result.foo, 'bar')
  t.assert.strictEqual(verified.calls, 1)
})

test('fastify.jwt.verify delivers async key verification errors to the callback', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, { secret: 'supersecret' }).ready()

  const token = createSigner({ key: 'another secret' })({ foo: 'bar' })
  const { err, result, calls } = await callbackResult(cb =>
    fastify.jwt.verify(token, { key: async () => 'supersecret' }, cb)
  )

  t.assert.strictEqual(err.code, 'FAST_JWT_INVALID_SIGNATURE')
  t.assert.strictEqual(result, undefined)
  t.assert.strictEqual(calls, 1)
})

test('fastify.jwt.verify delivers errors to the callback with a plugin-level async secret', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, { secret: async () => 'supersecret' }).ready()

  const token = createSigner({ key: 'another secret' })({ foo: 'bar' })
  const { err, result, calls } = await callbackResult(cb => fastify.jwt.verify(token, cb))

  t.assert.strictEqual(err.code, 'FAST_JWT_INVALID_SIGNATURE')
  t.assert.strictEqual(result, undefined)
  t.assert.strictEqual(calls, 1)
})

test('fastify.jwt.sign and verify deliver callback-style key results to the callback', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, { secret: 'supersecret' }).ready()
  const key = (decoded, done) => done(null, 'supersecret')

  const signed = await callbackResult(cb => fastify.jwt.sign({ foo: 'bar' }, { key }, cb))
  t.assert.strictEqual(signed.err, null)
  t.assert.strictEqual(typeof signed.result, 'string')

  const verified = await callbackResult(cb => fastify.jwt.verify(signed.result, { key }, cb))
  t.assert.strictEqual(verified.err, null)
  t.assert.strictEqual(verified.result.foo, 'bar')
})

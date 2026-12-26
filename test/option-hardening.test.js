'use strict'

const { test } = require('node:test')
const { createHmac, createPublicKey } = require('node:crypto')
const Fastify = require('fastify')
const { createSigner, TokenError } = require('fast-jwt')
const jwt = require('..')

const helper = require('./helper')

const secret = 'option-hardening-secret'
const { publicKey } = helper.generateKeyPair()
const zeroWidthSpace = '\u200b'

function unsignedToken (alg, payload) {
  const header = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url')
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${encodedPayload}.`
}

function forgeHS256Token (key, payload) {
  const encode = part => Buffer.from(JSON.stringify(part)).toString('base64url')
  const data = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode(payload)}`
  const signature = createHmac('sha256', key).update(data).digest('base64url')
  return `${data}.${signature}`
}

async function verifyForgedToken (key) {
  const fastify = Fastify()
  fastify.register(jwt, { secret: async function () { return key } })

  fastify.get('/protected', async function (request) {
    return request.jwtVerify()
  })

  await fastify.ready()

  const response = await fastify.inject({
    method: 'GET',
    url: '/protected',
    headers: { authorization: `Bearer ${forgeHS256Token(key, { sub: 'attacker' })}` }
  })

  await fastify.close()
  return response
}

test('undefined per-call options preserve global defaults', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, {
    secret,
    decode: { checkTyp: 'JWT' },
    sign: { iss: 'trusted' },
    verify: { allowedIss: 'trusted' }
  })

  fastify.get('/sign-flat', function (_request, reply) {
    return reply.jwtSign({ value: true }, { iss: undefined, jti: 'flat' })
  })
  fastify.get('/sign-nested', function (_request, reply) {
    return reply.jwtSign({ value: true }, { sign: { iss: undefined, jti: 'nested' } })
  })
  fastify.get('/verify-flat', function (request) {
    return request.jwtVerify({ allowedIss: undefined })
  })
  fastify.get('/verify-nested', function (request) {
    return request.jwtVerify({ verify: { allowedIss: undefined } })
  })
  fastify.get('/decode-nested', function (request) {
    return request.jwtDecode({ decode: { checkTyp: undefined } })
  })

  await fastify.ready()
  t.after(() => fastify.close())

  const directToken = fastify.jwt.sign(
    { value: true },
    { iss: undefined, jti: 'direct' }
  )
  const directPayload = fastify.jwt.decode(directToken)
  t.assert.strictEqual(directPayload.iss, 'trusted')
  t.assert.strictEqual(directPayload.jti, 'direct')

  const untrustedIssuerToken = createSigner({ key: secret, iss: 'untrusted' })({ value: true })
  t.assert.throws(
    () => fastify.jwt.verify(untrustedIssuerToken, { allowedIss: undefined }),
    error => error.code === TokenError.codes.invalidClaimValue
  )

  for (const [url, jti] of [
    ['/sign-flat', 'flat'],
    ['/sign-nested', 'nested']
  ]) {
    const response = await fastify.inject(url)
    t.assert.strictEqual(response.statusCode, 200)
    const payload = fastify.jwt.decode(response.body)
    t.assert.strictEqual(payload.iss, 'trusted')
    t.assert.strictEqual(payload.jti, jti)
  }

  const authorization = { authorization: `Bearer ${untrustedIssuerToken}` }
  for (const url of ['/verify-flat', '/verify-nested']) {
    const response = await fastify.inject({ url, headers: authorization })
    t.assert.strictEqual(response.statusCode, 401)
    t.assert.strictEqual(response.json().code, 'FST_JWT_AUTHORIZATION_TOKEN_INVALID')
  }

  const wrongTypeToken = createSigner({ key: secret, typ: 'NOT-JWT' })({ value: true })
  const decodeResponse = await fastify.inject({
    url: '/decode-nested',
    headers: { authorization: `Bearer ${wrongTypeToken}` }
  })
  t.assert.strictEqual(decodeResponse.statusCode, 401)
  t.assert.strictEqual(decodeResponse.json().code, 'FST_JWT_AUTHORIZATION_TOKEN_INVALID')
})

test('direct verify honors global decode.checkTyp', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, {
    secret,
    decode: { checkTyp: 'JWT' }
  })
  await fastify.register(jwt, {
    secret,
    namespace: 'custom',
    decode: { checkTyp: 'JWT' }
  })
  await fastify.ready()
  t.after(() => fastify.close())

  const validToken = createSigner({ key: secret, typ: 'JWT' })({ value: true })
  const wrongTypeToken = createSigner({ key: secret, typ: 'logout+jwt' })({ value: true })
  const missingTypeToken = createSigner({ key: secret, header: { typ: undefined } })({ value: true })

  for (const decorator of [fastify.jwt, fastify.jwt.custom]) {
    t.assert.strictEqual(decorator.verify(validToken).value, true)
    for (const token of [wrongTypeToken, missingTypeToken]) {
      t.assert.throws(
        () => decorator.verify(token),
        error => error.code === TokenError.codes.invalidType
      )
    }
  }

  await new Promise((resolve) => {
    fastify.jwt.verify(validToken, function (error, payload) {
      t.assert.ifError(error)
      t.assert.strictEqual(payload.value, true)
      resolve()
    })
  })

  await new Promise((resolve) => {
    fastify.jwt.verify(wrongTypeToken, { key: async () => secret }, function (error, payload) {
      t.assert.strictEqual(error.code, TokenError.codes.invalidType)
      t.assert.strictEqual(payload, undefined)
      resolve()
    })
  })

  t.assert.throws(
    () => fastify.jwt.verify(wrongTypeToken, { allowedIss: undefined }),
    error => error.code === TokenError.codes.invalidType
  )

  const customToken = createSigner({ key: secret, typ: 'custom+jwt' })({ value: true })
  t.assert.strictEqual(
    fastify.jwt.verify(customToken, { checkTyp: 'custom+jwt' }).value,
    true
  )

  t.assert.throws(
    () => fastify.jwt.verify('not-a-token'),
    error => error.code === TokenError.codes.malformed
  )
})

test('global verify.checkTyp takes precedence over global decode.checkTyp', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, {
    secret,
    decode: { checkTyp: 'JWT' },
    verify: { checkTyp: 'custom+jwt' }
  })
  await fastify.ready()
  t.after(() => fastify.close())

  const customToken = createSigner({ key: secret, typ: 'custom+jwt' })({ value: true })
  const defaultTypToken = createSigner({ key: secret, typ: 'JWT' })({ value: true })
  t.assert.strictEqual(fastify.jwt.verify(customToken).value, true)
  t.assert.throws(
    () => fastify.jwt.verify(defaultTypToken),
    error => error.code === TokenError.codes.invalidType
  )
})

test('route methods reject mixed flat and nested options', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, { secret })

  fastify.get('/sign-mixed', function (_request, reply) {
    return reply.jwtSign(
      { value: true },
      { sign: { jti: 'mixed' }, expiresIn: 60 }
    )
  })
  fastify.get('/verify-mixed', function (request) {
    return request.jwtVerify({ decode: {}, maxAge: 1 })
  })
  fastify.get('/sign-extended', function (_request, reply) {
    return reply.jwtSign(
      { value: true },
      { sign: { expiresIn: 60 }, verify: {}, decode: {} }
    )
  })

  await fastify.ready()
  t.after(() => fastify.close())

  const signResponse = await fastify.inject('/sign-mixed')
  t.assert.strictEqual(signResponse.statusCode, 500)
  t.assert.strictEqual(signResponse.json().code, TokenError.codes.invalidOption)
  t.assert.strictEqual(
    signResponse.json().message,
    'The options must use either the flat or nested format, not both.'
  )

  const oldToken = createSigner({ key: secret })({
    value: true,
    iat: Math.floor(Date.now() / 1000) - 10
  })
  const verifyResponse = await fastify.inject({
    url: '/verify-mixed',
    headers: { authorization: `Bearer ${oldToken}` }
  })
  t.assert.strictEqual(verifyResponse.statusCode, 500)
  t.assert.strictEqual(verifyResponse.json().code, TokenError.codes.invalidOption)
  t.assert.strictEqual(
    verifyResponse.json().message,
    'The options must use either the flat or nested format, not both.'
  )

  const extendedResponse = await fastify.inject('/sign-extended')
  t.assert.strictEqual(extendedResponse.statusCode, 200)
  const extendedPayload = fastify.jwt.decode(extendedResponse.body)
  t.assert.strictEqual(extendedPayload.exp - extendedPayload.iat, 60)
})

test('fast-jwt rejects empty per-call verification keys', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, {
    secret,
    verify: { algorithms: ['HS256'] }
  })

  fastify.get('/verify-empty-key', function (request) {
    return request.jwtVerify({ verify: { key: '' } })
  })

  await fastify.ready()
  t.after(() => fastify.close())

  const token = unsignedToken('HS256', { sub: 'attacker', admin: true })

  for (const key of ['', null]) {
    t.assert.throws(
      () => fastify.jwt.verify(token, { key }),
      error => error.code === TokenError.codes.invalidKey
    )
  }

  const response = await fastify.inject({
    url: '/verify-empty-key',
    headers: { authorization: `Bearer ${token}` }
  })
  t.assert.strictEqual(response.statusCode, 401)
  t.assert.strictEqual(response.json().code, 'FST_JWT_AUTHORIZATION_TOKEN_INVALID')
})

test('fast-jwt cache rejects tokens after exp when iat is absent', async function (t) {
  const originalNow = Date.now
  const initialNow = 1_700_000_000_000
  const exp = Math.floor(initialNow / 1000) + 1
  const token = createSigner({
    key: secret,
    algorithm: 'HS256',
    noTimestamp: true
  })({ value: true, exp })

  const fastify = Fastify()
  await fastify.register(jwt, {
    secret,
    verify: {
      algorithms: ['HS256'],
      cache: true,
      cacheTTL: 60_000
    }
  }).ready()

  try {
    Date.now = () => initialNow
    t.assert.strictEqual(fastify.jwt.verify(token).value, true)

    Date.now = () => exp * 1000 + 1
    t.assert.throws(
      () => fastify.jwt.verify(token),
      error => error.code === TokenError.codes.expired
    )
  } finally {
    Date.now = originalNow
    await fastify.close()
  }
})

test('public key material is not usable as an HMAC secret', async function (t) {
  t.plan(3)

  await t.test('serialized asymmetric JWK', async function (t) {
    t.plan(2)

    const jwk = JSON.stringify(createPublicKey(publicKey).export({ format: 'jwk' }))
    const response = await verifyForgedToken(jwk)

    t.assert.strictEqual(response.statusCode, 401)
    t.assert.strictEqual(JSON.parse(response.payload).code, 'FST_JWT_AUTHORIZATION_TOKEN_INVALID')
  })

  await t.test('serialized asymmetric JWKS', async function (t) {
    t.plan(2)

    const jwks = JSON.stringify({ keys: [createPublicKey(publicKey).export({ format: 'jwk' })] })
    const response = await verifyForgedToken(jwks)

    t.assert.strictEqual(response.statusCode, 401)
    t.assert.strictEqual(JSON.parse(response.payload).code, 'FST_JWT_AUTHORIZATION_TOKEN_INVALID')
  })

  await t.test('PEM hidden behind a zero width character', async function (t) {
    t.plan(1)

    const response = await verifyForgedToken(`${zeroWidthSpace}${publicKey}`)

    t.assert.notStrictEqual(response.statusCode, 200, 'the forged HS256 token must not authenticate the request')
  })
})

test('a symmetric JWK is still usable as an HMAC secret', async function (t) {
  t.plan(1)

  const fastify = Fastify()
  fastify.register(jwt, { secret: JSON.stringify({ kty: 'oct', k: 'c3VwZXJzZWNyZXQ' }) })
  await fastify.ready()

  const token = fastify.jwt.sign({ foo: 'bar' })
  t.assert.strictEqual(fastify.jwt.verify(token).foo, 'bar')

  await fastify.close()
})

test('direct sign and verify reject nested options', async function (t) {
  const fastify = Fastify()
  await fastify.register(jwt, { secret })
  await fastify.register(jwt, { secret, namespace: 'other' })
  await fastify.ready()
  t.after(() => fastify.close())

  const otherKey = 'other-domain-secret'
  const globalToken = fastify.jwt.sign({ value: true })

  function isNestedOptionError (method, alternative) {
    return key => error => error.code === TokenError.codes.invalidOption &&
      error.message === `The "${key}" option is not supported by ${method}(), use ${alternative}() for the nested format or pass the options in the flat format.`
  }

  const signError = isNestedOptionError('fastify.jwt.sign', 'reply.jwtSign')
  const verifyError = isNestedOptionError('fastify.jwt.verify', 'request.jwtVerify')

  for (const decorator of [fastify.jwt, fastify.jwt.other]) {
    for (const key of ['decode', 'sign', 'verify']) {
      t.assert.throws(
        () => decorator.sign({ value: true }, { [key]: { key: otherKey } }),
        signError(key)
      )
      t.assert.throws(
        () => decorator.verify(globalToken, { [key]: { key: otherKey } }),
        verifyError(key)
      )
    }
  }

  await new Promise((resolve) => {
    fastify.jwt.sign({ value: true }, { sign: { key: otherKey } }, (error, token) => {
      t.assert.ok(signError('sign')(error))
      t.assert.strictEqual(token, undefined)
      resolve()
    })
  })

  await new Promise((resolve) => {
    fastify.jwt.verify(globalToken, { verify: { key: otherKey } }, (error, payload) => {
      t.assert.ok(verifyError('verify')(error))
      t.assert.strictEqual(payload, undefined)
      resolve()
    })
  })

  // undefined nested keys have no effect, so they are still accepted
  const token = fastify.jwt.sign({ value: true }, { sign: undefined, jti: 'flat' })
  t.assert.strictEqual(fastify.jwt.verify(token, { verify: undefined }).jti, 'flat')

  // the flat format still honors a per-call key
  t.assert.throws(
    () => fastify.jwt.verify(globalToken, { key: otherKey }),
    error => error.code === TokenError.codes.invalidSignature
  )
  const otherToken = fastify.jwt.sign({ value: true }, { key: otherKey })
  t.assert.strictEqual(fastify.jwt.verify(otherToken, { key: otherKey }).value, true)
})

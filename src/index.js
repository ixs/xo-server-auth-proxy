'use strict'

const { BlockList, isIP } = require('node:net')
const { TextDecoder } = require('node:util')
const { Strategy } = require('passport-strategy')

const PROVIDER = 'proxy'
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/

exports.configurationSchema = {
  type: 'object',
  properties: {
    trustedProxyAddress: {
      title: 'Trusted proxy IP address',
      description: 'The immediate TCP peer address of Apache. Do not use a forwarded client address.',
      type: 'string',
      minLength: 1,
    },
    identityHeader: {
      title: 'Identity header',
      description: 'The header set by OIDCAuthNHeader, containing the stable issuer-scoped identity.',
      type: 'string',
      default: 'X-Remote-User',
    },
    usernameHeader: {
      title: 'Username claim header (optional)',
      description: 'A unique XO username claim. If omitted, the stable identity is used as the XO username.',
      type: 'string',
      minLength: 1,
    },
    usernameEncoding: {
      title: 'Username claim encoding',
      description: 'Use base64url when Apache uses OIDCPassClaimsAs headers base64url.',
      type: 'string',
      enum: ['plain', 'base64url'],
      default: 'plain',
    },
    proxyLogoutUrl: {
      title: 'Proxy logout URL',
      description:
        'Local Apache mod_auth_openidc logout URL. Configure it to end the proxy session and return to XO after logout.',
      type: 'string',
      pattern: '^/(?!/)[^\\s\\\\#]*$',
    },
  },
  required: ['trustedProxyAddress', 'proxyLogoutUrl'],
}

function assertSafeValue(value, label) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 1024 ||
    value.trim() !== value ||
    /[\x00-\x1f\x7f-\x9f]/.test(value)
  ) {
    throw new Error(`Invalid ${label}`)
  }
  return value
}

function getHeader(req, name) {
  if (!Array.isArray(req.rawHeaders)) {
    throw new Error('Raw request headers are unavailable')
  }
  const expected = name.toLowerCase()
  let value
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    if (req.rawHeaders[i].toLowerCase() === expected) {
      if (value !== undefined) {
        throw new Error(`Duplicate ${name} header`)
      }
      value = req.rawHeaders[i + 1]
    }
  }
  return assertSafeValue(value, name)
}

function decodeUsername(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    throw new Error('Invalid base64url username claim')
  }
  const bytes = Buffer.from(value, 'base64url')
  if (bytes.toString('base64url') !== value) {
    throw new Error('Invalid base64url username claim')
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
}

class ProxyStrategy extends Strategy {
  constructor(plugin) {
    super()
    this.name = PROVIDER
    this._plugin = plugin
  }

  authenticate(req) {
    this._plugin.authenticate(req).then(
      user => this.success(user),
      error => this.error(error)
    )
  }
}

class AuthProxy {
  constructor(xo) {
    this._xo = xo
  }

  configure(conf) {
    const version = isIP(conf.trustedProxyAddress)
    if (version === 0) {
      throw new Error('trustedProxyAddress must be an IPv4 or IPv6 address')
    }
    const identityHeader = conf.identityHeader ?? 'X-Remote-User'
    const usernameHeader = conf.usernameHeader
    const usernameEncoding = conf.usernameEncoding ?? 'plain'
    if (!HEADER_NAME.test(identityHeader) || (usernameHeader !== undefined && !HEADER_NAME.test(usernameHeader))) {
      throw new Error('Invalid HTTP header name')
    }
    if (!['plain', 'base64url'].includes(usernameEncoding)) {
      throw new Error('Invalid username encoding')
    }
    if (usernameHeader === undefined && usernameEncoding !== 'plain') {
      throw new Error('usernameEncoding requires usernameHeader')
    }
    if (
      typeof conf.proxyLogoutUrl !== 'string' ||
      !/^\/(?!\/)[^\u0000-\u0020\\#]*$/.test(conf.proxyLogoutUrl)
    ) {
      throw new Error('proxyLogoutUrl must be a local absolute path without a fragment')
    }

    const trustedPeers = new BlockList()
    trustedPeers.addAddress(conf.trustedProxyAddress, version === 4 ? 'ipv4' : 'ipv6')
    this._conf = { identityHeader, usernameHeader, usernameEncoding, proxyLogoutUrl: conf.proxyLogoutUrl, trustedPeers }
  }

  _checkMergeDisabled() {
    if (this._xo.config.get('authentication.mergeProvidersUsers') !== false) {
      throw new Error('Set authentication.mergeProvidersUsers = false before enabling proxy authentication')
    }
  }

  async load() {
    if (this._conf === undefined) {
      throw new Error('Proxy authentication is not configured')
    }
    this._checkMergeDisabled()
    const unregisterHttpHandler = await this._xo.registerHttpRequestHandler('/signout', this._handleSignOut)
    try {
      const unregisterPassportStrategy = this._xo.registerPassportStrategy(new ProxyStrategy(this), {
        name: PROVIDER,
        label: 'Trusted proxy',
      })
      this._unregister = () => {
        unregisterPassportStrategy()
        unregisterHttpHandler()
      }
    } catch (error) {
      unregisterHttpHandler()
      throw error
    }
  }

  unload() {
    this._unregister()
    this._unregister = undefined
  }

  async authenticate(req) {
    this._checkMergeDisabled()
    const { identityHeader, usernameHeader, usernameEncoding, trustedPeers } = this._conf
    const address = req.socket?.remoteAddress
    const version = isIP(address)
    if (version === 0 || !trustedPeers.check(address, version === 4 ? 'ipv4' : 'ipv6')) {
      throw new Error('Proxy authentication request from an untrusted peer')
    }

    const id = getHeader(req, identityHeader)
    if (id.includes(',')) {
      throw new Error('Invalid proxy identity: commas are not accepted')
    }
    let name = id
    if (usernameHeader !== undefined) {
      name = getHeader(req, usernameHeader)
      if (usernameEncoding === 'base64url') {
        name = decodeUsername(name)
      }
      assertSafeValue(name, 'username claim')
    }

    return this._xo.registerUser2(PROVIDER, { user: { id, name } })
  }

  _handleSignOut = async (req, res) => {
    if (req.method !== 'GET') {
      res.setHeader('Allow', 'GET')
      res.statusCode = 405
      res.end()
      return
    }

    const tokenId = req.cookies?.token
    if (typeof tokenId === 'string' && (await this._xo.isValidAuthenticationToken(tokenId))) {
      await this._xo.deleteAuthenticationToken(tokenId)
    }

    res.clearCookie('token', this._xo.config.get('http.cookies') ?? {})
    res.redirect(303, this._conf.proxyLogoutUrl)
  }
}

exports.default = ({ xo }) => new AuthProxy(xo)

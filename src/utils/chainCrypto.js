import * as secp256k1 from '@noble/secp256k1'
import * as ed25519 from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha512'
import { keccak_256, sha3_256 } from '@noble/hashes/sha3'
import { sha256 } from '@noble/hashes/sha256'
import { ripemd160 } from '@noble/hashes/ripemd160'
import { blake2b } from '@noble/hashes/blake2b'
import bs58 from 'bs58'

// @noble/ed25519 v2 doesn't bundle a hash implementation — it must be wired
// in explicitly, or every ed25519 call (Solana/Sui/Aptos) throws "hashes.
// sha512Sync not set". Chunks must be concatenated before hashing (sha512Sync
// receives variadic Uint8Array chunks per @noble's API contract) -- passing
// them straight to sha512(...m) without concatBytes silently hashes only the
// first chunk. Idempotency-guarded so re-importing this module twice (e.g.
// in tests) never double-wires it.
if (!ed25519.etc.sha512Sync) {
  ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m))
}

/**
 * Multi-chain cryptography engine
 * Handles secp256k1, ed25519, schnorr across chains
 */

function hexToBytes(hex) {
  const h = hex.replace('0x', '')
  const bytes = new Uint8Array(h.length / 2)
  for (let i = 0; i < h.length; i += 2) {
    bytes[i / 2] = parseInt(h.substr(i, 2), 16)
  }
  return bytes
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')
}

// ── Base58Check encoding (Bitcoin) ──

function base58CheckEncode(version, payload) {
  const data = new Uint8Array(1 + payload.length)
  data[0] = version
  data.set(payload, 1)
  const checksum = sha256(sha256(data)).slice(0, 4)
  const full = new Uint8Array(data.length + 4)
  full.set(data)
  full.set(checksum, data.length)
  return bs58.encode(full)
}

// ── Bech32 encoding (Cosmos) ──

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
  let chk = 1
  for (const v of values) {
    const b = chk >> 25
    chk = ((chk & 0x1ffffff) << 5) ^ v
    for (let i = 0; i < 5; i++) {
      if ((b >> i) & 1) chk ^= GEN[i]
    }
  }
  return chk
}

function bech32HrpExpand(hrp) {
  const ret = []
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >> 5)
  ret.push(0)
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31)
  return ret
}

function bech32CreateChecksum(hrp, data) {
  const values = [...bech32HrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]
  const polymod = bech32Polymod(values) ^ 1
  const ret = []
  for (let i = 0; i < 6; i++) ret.push((polymod >> (5 * (5 - i))) & 31)
  return ret
}

function bech32Encode(hrp, data5bit) {
  const checksum = bech32CreateChecksum(hrp, data5bit)
  const combined = [...data5bit, ...checksum]
  return hrp + '1' + combined.map(d => BECH32_CHARSET[d]).join('')
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0, bits = 0
  const ret = []
  const maxv = (1 << toBits) - 1
  for (const value of data) {
    acc = (acc << fromBits) | value
    bits += fromBits
    while (bits >= toBits) {
      bits -= toBits
      ret.push((acc >> bits) & maxv)
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv)
  }
  return ret
}

export function getHashFunction(hashType) {
  switch (hashType) {
    case 'keccak256':
      return data => keccak_256(data)
    case 'sha256':
      return data => sha256(data)
    case 'blake2b':
      return data => blake2b(data, { dkLen: 32 })
    case 'sha3':
      return data => sha3_256(data)
    default:
      return data => keccak_256(data)
  }
}

export async function generateKeyForChain(chain) {
  const privateKey = crypto.getRandomValues(new Uint8Array(32))
  
  if (chain.curve === 'ed25519') {
    const publicKey = await ed25519.getPublicKey(privateKey)
    return {
      privateKey: bytesToHex(privateKey),
      publicKey: bytesToHex(publicKey),
      privateKeyBytes: privateKey,
      publicKeyBytes: publicKey,
    }
  } else {
    // secp256k1 / schnorr
    const publicKey = secp256k1.getPublicKey(privateKey, false)
    return {
      privateKey: bytesToHex(privateKey),
      publicKey: bytesToHex(publicKey),
      privateKeyBytes: privateKey,
      publicKeyBytes: publicKey,
    }
  }
}

export async function generateAddressForChain(chain, privateKey) {
  const privKeyBytes = typeof privateKey === 'string' ? hexToBytes(privateKey) : privateKey
  const hashFn = getHashFunction(chain.hash)

  let publicKeyBytes, address

  if (chain.curve === 'ed25519') {
    publicKeyBytes = await ed25519.getPublicKey(privKeyBytes)
  } else {
    // Ethereum needs uncompressed pubkey; Bitcoin/Cosmos use compressed
    const compressed = chain.id !== 'ethereum'
    publicKeyBytes = secp256k1.getPublicKey(privKeyBytes, compressed)
  }

  switch (chain.id) {
    case 'ethereum':
      address = deriveEthereumAddress(publicKeyBytes, hashFn)
      break
    case 'solana':
      address = deriveSolanaAddress(publicKeyBytes)
      break
    case 'bitcoin':
      address = deriveBitcoinAddress(publicKeyBytes, hashFn)
      break
    case 'sui':
      address = deriveSuiAddress(publicKeyBytes, hashFn)
      break
    case 'cosmos':
      address = deriveCosmosAddress(publicKeyBytes, hashFn)
      break
    case 'aptos':
      address = deriveAptosAddress(publicKeyBytes, hashFn)
      break
    default:
      address = deriveEthereumAddress(publicKeyBytes, hashFn)
  }
  
  return {
    address,
    privateKey: bytesToHex(privKeyBytes),
    publicKey: bytesToHex(publicKeyBytes),
  }
}

function deriveEthereumAddress(publicKey, hashFn) {
  // Remove first byte (0x04) for uncompressed
  const pubBytes = publicKey.slice(1)
  const hash = hashFn(pubBytes)
  const address = '0x' + bytesToHex(hash).slice(-40)
  return toChecksumAddress(address)
}

function deriveSolanaAddress(publicKey) {
  // Solana address = base58 encoding of the raw ed25519 public key (32 bytes)
  return bs58.encode(publicKey)
}

function deriveBitcoinAddress(publicKey, hashFn) {
  // P2PKH: Base58Check(0x00 || RIPEMD160(SHA256(compressed_pubkey)))
  const sha256Hash = sha256(publicKey)
  const hash160 = ripemd160(sha256Hash)
  return base58CheckEncode(0x00, hash160) // mainnet version byte
}

function deriveSuiAddress(publicKey, hashFn) {
  // Sui: blake2b(0x00 || pubkey) — scheme flag 0x00 = ed25519
  const flagged = new Uint8Array(1 + publicKey.length)
  flagged[0] = 0x00
  flagged.set(publicKey, 1)
  const hash = blake2b(flagged, { dkLen: 32 })
  return '0x' + bytesToHex(hash)
}

function deriveCosmosAddress(publicKey, hashFn) {
  // Cosmos: bech32("cosmos", RIPEMD160(SHA256(compressed_secp256k1_pubkey)))
  const sha256Hash = sha256(publicKey)
  const hash160 = ripemd160(sha256Hash)
  const words = convertBits(hash160, 8, 5, true)
  return bech32Encode('cosmos', words)
}

function deriveAptosAddress(publicKey, hashFn) {
  // Aptos: 0x + SHA3-256(pubkey || 0x00) — scheme byte 0x00 = ed25519
  const combined = new Uint8Array(publicKey.length + 1)
  combined.set(publicKey)
  combined[publicKey.length] = 0x00
  const hash = sha3_256(combined)
  return '0x' + bytesToHex(hash)
}

function toChecksumAddress(address) {
  const addr = address.toLowerCase().slice(2)
  const hashHex = bytesToHex(keccak_256(new TextEncoder().encode(addr)))
  let checksum = '0x'
  for (let i = 0; i < addr.length; i++) {
    checksum += parseInt(hashHex[i], 16) >= 8 ? addr[i].toUpperCase() : addr[i]
  }
  return checksum
}

// ── Per-chain address validation ──

const ADDRESS_VALIDATORS = {
  ethereum: (addr) => /^0x[0-9a-fA-F]{40}$/.test(addr),
  solana: (addr) => {
    try {
      const decoded = bs58.decode(addr)
      return decoded.length === 32
    } catch { return false }
  },
  bitcoin: (addr) => {
    try {
      const decoded = bs58.decode(addr)
      if (decoded.length !== 25) return false
      const payload = decoded.slice(0, 21)
      const checksum = decoded.slice(21)
      const hash = sha256(sha256(payload))
      return hash[0] === checksum[0] && hash[1] === checksum[1] &&
             hash[2] === checksum[2] && hash[3] === checksum[3]
    } catch { return false }
  },
  sui: (addr) => /^0x[0-9a-fA-F]{64}$/.test(addr),
  cosmos: (addr) => /^cosmos1[a-z0-9]{38}$/.test(addr),
  aptos: (addr) => /^0x[0-9a-fA-F]{64}$/.test(addr),
}

export function validateAddressForChain(address, chainId) {
  const validator = ADDRESS_VALIDATORS[chainId]
  if (!validator) return { valid: false, error: `Unknown chain: ${chainId}` }
  const valid = validator(address)
  return { valid, error: valid ? null : `Invalid ${chainId} address format` }
}

export function matchesPatternForChain(address, chain, prefix, suffix) {
  if (chain.id === 'bitcoin' || chain.id === 'solana') {
    // Base58 addresses — case-sensitive matching
    const addr = chain.id === 'bitcoin' ? address.slice(1) : address
    const prefixMatch = !prefix || addr.startsWith(prefix)
    const suffixMatch = !suffix || addr.endsWith(suffix)
    return prefixMatch && suffixMatch
  }

  if (chain.id === 'cosmos') {
    // Bech32 — strip "cosmos1" prefix, lowercase
    const addr = address.replace(/^cosmos1/, '')
    const prefixMatch = !prefix || addr.startsWith(prefix.toLowerCase())
    const suffixMatch = !suffix || addr.endsWith(suffix.toLowerCase())
    return prefixMatch && suffixMatch
  }

  // Hex addresses (ETH, Sui, Aptos) — strip 0x, case-insensitive
  const hexAddr = address.replace(/^0x/, '').toLowerCase()
  const prefixMatch = !prefix || hexAddr.startsWith(prefix.toLowerCase())
  const suffixMatch = !suffix || hexAddr.endsWith(suffix.toLowerCase())
  return prefixMatch && suffixMatch
}

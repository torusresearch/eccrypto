import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToNumberBE, concatBytes, equalBytes } from "@noble/curves/utils.js";

type ByteCipher = {
  update: (data: Uint8Array) => Uint8Array;
  final: () => Uint8Array;
};

type NodeCryptoLike = {
  randomBytes?: (size: number) => Uint8Array;
  getRandomValues?: (array: Uint8Array) => Uint8Array;
  subtle?: SubtleCrypto;
  webkitSubtle?: SubtleCrypto;
  createHash?: (algorithm: string) => {
    update: (msg: Uint8Array) => { digest: () => Uint8Array };
  };
  createCipheriv?: (algorithm: string, key: Uint8Array, iv: Uint8Array) => ByteCipher;
  createDecipheriv?: (algorithm: string, key: Uint8Array, iv: Uint8Array) => ByteCipher;
  createHmac?: (
    algorithm: string,
    key: Uint8Array
  ) => {
    update: (msg: Uint8Array) => void;
    digest: () => Uint8Array;
  };
};

const browserCrypto = (globalThis.crypto || (globalThis as { msCrypto?: Crypto }).msCrypto || {}) as NodeCryptoLike;
const subtle = (browserCrypto.subtle || browserCrypto.webkitSubtle) as SubtleCrypto;

const SECP256K1_GROUP_ORDER = BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");

export interface Ecies {
  iv: Uint8Array;
  ephemPublicKey: Uint8Array;
  ciphertext: Uint8Array;
  mac: Uint8Array;
}

function assert(condition: boolean, message: string) {
  if (!condition) {
    throw new Error(message || "Assertion failed");
  }
}

function isValidPrivateKey(privateKey: Uint8Array): boolean {
  if (privateKey.length !== 32) {
    return false;
  }
  const privateKeyBigInt = bytesToNumberBE(privateKey);
  return (
    privateKeyBigInt > 0n &&
    // > 0
    privateKeyBigInt < SECP256K1_GROUP_ORDER
  ); // < G
}

/* This must check if we're in the browser or
not, since the functions are different and does
not convert using browserify */
function randomBytes(size: number): Uint8Array {
  if (typeof browserCrypto.getRandomValues !== "function") {
    if (typeof browserCrypto.randomBytes !== "function") {
      throw new Error("No random number generator available");
    }
    return browserCrypto.randomBytes(size);
  }
  const arr = new Uint8Array(size);
  browserCrypto.getRandomValues(arr);
  return arr;
}

async function sha512(msg: Uint8Array): Promise<Uint8Array> {
  if (typeof browserCrypto.createHash !== "function") {
    const hash = await subtle.digest("SHA-512", msg as BufferSource);
    return new Uint8Array(hash);
  }
  const hash = browserCrypto.createHash("sha512");
  return new Uint8Array(hash.update(msg).digest());
}

type AesFunctionType = (iv: Uint8Array, key: Uint8Array, data: Uint8Array) => Promise<Uint8Array>;

function getAes(op: "encrypt" | "decrypt"): AesFunctionType {
  return async function (iv: Uint8Array, key: Uint8Array, data: Uint8Array) {
    if (subtle && subtle[op] && subtle.importKey) {
      const importAlgorithm = {
        name: "AES-CBC",
      };
      const cryptoKey = await subtle.importKey("raw", key as BufferSource, importAlgorithm, false, [op]);
      const encAlgorithm = {
        name: "AES-CBC",
        iv,
      };
      // encrypt and decrypt ops are not implemented in react-native-quick-crypto yet.
      const result = await subtle[op](encAlgorithm, cryptoKey, data as BufferSource);
      return new Uint8Array(result);
    } else if (op === "encrypt" && typeof browserCrypto.createCipheriv === "function") {
      // This is available if crypto is polyfilled in react native environment
      const cipher = browserCrypto.createCipheriv("aes-256-cbc", key, iv);
      const firstChunk = cipher.update(data);
      const secondChunk = cipher.final();

      return concatBytes(firstChunk, secondChunk);
    } else if (op === "decrypt" && typeof browserCrypto.createDecipheriv === "function") {
      const decipher = browserCrypto.createDecipheriv("aes-256-cbc", key, iv);
      const firstChunk = decipher.update(data);
      const secondChunk = decipher.final();
      return concatBytes(firstChunk, secondChunk);
    }
    throw new Error(`Unsupported operation: ${op}`);
  };
}
const aesCbcEncrypt = getAes("encrypt");
const aesCbcDecrypt = getAes("decrypt");

async function hmacSha256Sign(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  if (typeof browserCrypto.createHmac !== "function") {
    const importAlgorithm = {
      name: "HMAC",
      hash: {
        name: "SHA-256",
      },
    };
    const cryptoKey = await subtle.importKey("raw", key as BufferSource, importAlgorithm, false, ["sign", "verify"]);
    const sig = await subtle.sign("HMAC", cryptoKey, msg as BufferSource);
    const result = new Uint8Array(sig);
    return result;
  }
  const hmac = browserCrypto.createHmac("sha256", key);
  hmac.update(msg);
  const result = hmac.digest();
  return result;
}

async function hmacSha256Verify(key: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
  const expectedSig = await hmacSha256Sign(key, msg);
  return equalBytes(expectedSig, sig);
}

function assertValidPrivateKey(privateKey: Uint8Array): void {
  assert(isValidPrivateKey(privateKey), "Bad private key");
}

function assertValidPublicKey(publicKey: Uint8Array): void {
  const isValid = secp256k1.utils.isValidPublicKey(publicKey, true) || secp256k1.utils.isValidPublicKey(publicKey, false);
  assert(isValid, "Bad public key");
}

function assertValidMessage(msg: Uint8Array): void {
  assert(msg.length > 0, "Message should not be empty");
  assert(msg.length <= 32, "Message is too long");
}

/**
 * Generate a new valid private key. Will use the window.crypto or window.msCrypto as source
 * depending on your browser.
 */
export const generatePrivate = function (): Uint8Array {
  let privateKey = randomBytes(32);
  while (!isValidPrivateKey(privateKey)) {
    privateKey = randomBytes(32);
  }
  return privateKey;
};

export const getPublic = function (privateKey: Uint8Array): Uint8Array {
  assertValidPrivateKey(privateKey);
  return secp256k1.getPublicKey(privateKey, false);
};

/**
 * Get compressed version of public key.
 */
export const getPublicCompressed = function (privateKey: Uint8Array): Uint8Array {
  assertValidPrivateKey(privateKey);
  return secp256k1.getPublicKey(privateKey);
};

export const sign = async function (privateKey: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  assertValidPrivateKey(privateKey);
  assertValidMessage(msg);
  const sig = secp256k1.sign(msg, privateKey, {
    prehash: false,
    format: "der",
  });
  return sig;
};

export const verify = async function (publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<null> {
  assertValidPublicKey(publicKey);
  assertValidMessage(msg);
  // Accept high-S signatures as well: they are valid ECDSA, and other signers (e.g. OpenSSL) don't normalize S.
  if (secp256k1.verify(sig, msg, publicKey, { prehash: false, format: "der", lowS: false })) return null;
  throw new Error("Bad signature");
};

export const derive = async function (privateKeyA: Uint8Array, publicKeyB: Uint8Array): Promise<Uint8Array> {
  assertValidPrivateKey(privateKeyA);
  assertValidPublicKey(publicKeyB);

  // Strip leading zeros for backwards compatibility with older versions
  // that used elliptic's BN.toArray() which didn't include leading zeros.
  // Use derivePadded() if you need a fixed 32-byte output.
  const sharedSecret = secp256k1.getSharedSecret(privateKeyA, publicKeyB);
  const Px = sharedSecret.subarray(1);

  const i = Px.findIndex((byte) => byte !== 0);

  return Px.subarray(i);
};

export const deriveUnpadded = derive;

export const derivePadded = async function (privateKeyA: Uint8Array, publicKeyB: Uint8Array): Promise<Uint8Array> {
  assertValidPrivateKey(privateKeyA);
  assertValidPublicKey(publicKeyB);
  const sharedSecret = secp256k1.getSharedSecret(privateKeyA, publicKeyB);
  return sharedSecret.subarray(1);
};

export const encrypt = async function (
  publicKeyTo: Uint8Array,
  msg: Uint8Array,
  opts?: { iv?: Uint8Array; ephemPrivateKey?: Uint8Array; padding?: boolean }
): Promise<Ecies> {
  opts = opts || {};
  const padding = opts.padding ?? true;

  let ephemPrivateKey = opts.ephemPrivateKey || randomBytes(32);
  // There is a very unlikely possibility that it is not a valid key
  while (!isValidPrivateKey(ephemPrivateKey)) {
    ephemPrivateKey = opts.ephemPrivateKey || randomBytes(32);
  }
  const ephemPublicKey = getPublic(ephemPrivateKey);
  const deriveLocal = padding ? derivePadded : deriveUnpadded;
  const Px = await deriveLocal(ephemPrivateKey, publicKeyTo);
  const hash = await sha512(Px);
  const iv = opts.iv || randomBytes(16);
  const encryptionKey = hash.slice(0, 32);
  const macKey = hash.slice(32);
  const ciphertext = await aesCbcEncrypt(iv, encryptionKey, msg);
  const dataToMac = concatBytes(iv, ephemPublicKey, ciphertext);
  const mac = await hmacSha256Sign(macKey, dataToMac);
  return {
    iv,
    ephemPublicKey,
    ciphertext,
    mac,
  };
};

export const decrypt = async function (privateKey: Uint8Array, opts: Ecies, _padding?: boolean): Promise<Uint8Array> {
  const padding = _padding ?? false;
  const deriveLocal = padding ? derivePadded : deriveUnpadded;
  const Px = await deriveLocal(privateKey, opts.ephemPublicKey);
  const hash = await sha512(Px);
  const encryptionKey = hash.slice(0, 32);
  const macKey = hash.slice(32);
  const dataToMac = concatBytes(opts.iv, opts.ephemPublicKey, opts.ciphertext);
  const macGood = await hmacSha256Verify(macKey, dataToMac, opts.mac);
  if (!macGood && padding === false) {
    return decrypt(privateKey, opts, true);
  } else if (!macGood && padding === true) {
    throw new Error("bad MAC after trying padded");
  }
  const msg = await aesCbcDecrypt(opts.iv, encryptionKey, opts.ciphertext);
  return msg;
};

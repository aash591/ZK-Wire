const crypto = require("crypto");

const WRAPPER_PLAIN = Buffer.from([0x50, 0x50, 0x82, 0x7d]);
const WRAPPER_CRYPT = Buffer.from([0x50, 0x50, 0x83, 0x7c]);
const CRYPTO_MASK = 0xaabbccdd;
const PAYLOAD_MAGIC = Buffer.from([0xaa, 0xbb]);
const AES_IV = Buffer.from([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
const CRC32_SEED = 0xffeebbaa;

const CMD_CONNECT = 1000;
const CMD_ACK_OK = 2000;
const CMD_ACK_ERROR = 2001;
const CMD_KEY_EXCHANGE_INIT = 10063;
const CMD_KEY_EXCHANGE_VERIFY = 10064;
const CMD_KEY_EXCHANGE_COMPLETE = 10065;
const LICENSE_STREAM_KEY = Buffer.from("zkteco zklicensescar", "ascii");
const DEFAULT_CLIENT_R2 = 0x55443322;

function u32(value) {
  return value >>> 0;
}

function rol32(value, bits) {
  return u32((value << bits) | (value >>> (32 - bits)));
}

function ror32(value, bits) {
  return u32((value >>> bits) | (value << (32 - bits)));
}

function readU16LE(buffer, offset) {
  return buffer.readUInt16LE(offset);
}

function readU32LE(buffer, offset) {
  return buffer.readUInt32LE(offset);
}

function zkChecksum(commandAndPayload) {
  let sum = 0;
  let offset = 0;
  while (offset + 1 < commandAndPayload.length) {
    sum += commandAndPayload.readUInt16LE(offset);
    if (sum > 0xffff) {
      sum = (sum & 0xffff) + (sum >>> 16);
    }
    offset += 2;
  }
  if (offset < commandAndPayload.length) {
    sum += commandAndPayload[offset];
  }
  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return (~sum) & 0xffff;
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let bit = 0; bit < 8; bit += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function vendorCrc32(payload) {
  let crc = CRC32_SEED;
  for (const byte of payload) {
    crc = CRC32_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  }
  return crc >>> 0;
}

function appendVendorCrc(payload) {
  const out = Buffer.alloc(payload.length + 4);
  payload.copy(out, 0);
  out.writeUInt32LE(vendorCrc32(payload), payload.length);
  return out;
}

function verifyVendorCrc(payloadWithCrc) {
  if (payloadWithCrc.length < 4) {
    return false;
  }
  const payload = payloadWithCrc.subarray(0, payloadWithCrc.length - 4);
  return payloadWithCrc.readUInt32LE(payload.length) === vendorCrc32(payload);
}

function buildKeyExchangeInitRaw(publicKeyText) {
  const publicKey = Buffer.from(publicKeyText, "ascii");
  if (publicKey.length > 0xffff) {
    throw new Error("public key text is too large for the handshake container");
  }
  const header = Buffer.from([0xaa, 0xbb, 0x03, publicKey.length & 0xff, publicKey.length >>> 8]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32LE(vendorCrc32(publicKey), 0);
  return Buffer.concat([header, publicKey, crc]);
}

function buildKeyExchangeVerifyRaw(sessionB) {
  const body = Buffer.alloc(9);
  body[0] = 0xaa;
  body[1] = 0xbb;
  body[2] = 0x02;
  body[3] = 0x04;
  body[4] = 0x00;
  body.writeUInt32LE(u32(sessionB), 5);
  const crc = Buffer.alloc(4);
  crc.writeUInt32LE(vendorCrc32(body.subarray(5, 9)), 0);
  return Buffer.concat([body, crc]);
}

function parseDeviceR1Raw(raw) {
  raw = Buffer.from(raw);
  if (raw.length < 13 || raw[0] !== 0xaa || raw[1] !== 0xbb || raw[2] !== 0x00) {
    throw new Error("bad device R1 payload magic");
  }
  const length = raw[3] | (raw[4] << 8);
  if (length !== 4 || raw.length < 5 + length + 4) {
    throw new Error(`unexpected device R1 length ${length}`);
  }
  const covered = raw.subarray(5, 5 + length);
  const crcRegion = raw.subarray(5, 5 + length + 4);
  if (!verifyVendorCrc(crcRegion)) {
    throw new Error("bad device R1 crc");
  }
  return {
    sessionA: u32(covered.readUInt32LE(0) ^ CRYPTO_MASK),
    rawSessionA: covered.readUInt32LE(0),
  };
}

function parseHandshakeContainerRaw(raw, expectedType) {
  raw = Buffer.from(raw);
  if (raw.length < 9 || raw[0] !== 0xaa || raw[1] !== 0xbb) {
    throw new Error("bad handshake container magic");
  }
  if (expectedType !== undefined && raw[2] !== expectedType) {
    throw new Error(`unexpected handshake container type ${raw[2]}, expected ${expectedType}`);
  }
  const length = raw[3] | (raw[4] << 8);
  const totalLength = 5 + length + 4;
  if (raw.length < totalLength) {
    throw new Error(`short handshake container: have ${raw.length}, need ${totalLength}`);
  }
  const payload = raw.subarray(5, 5 + length);
  const crcRegion = raw.subarray(5, totalLength);
  if (!verifyVendorCrc(crcRegion)) {
    throw new Error("bad handshake container crc");
  }
  return {
    type: raw[2],
    payload,
    raw: raw.subarray(0, totalLength),
  };
}

function parseDevicePublicKeyRaw(raw) {
  const parsed = parseHandshakeContainerRaw(raw, 1);
  return {
    publicKey: parsed.payload.toString("ascii"),
    payload: parsed.payload,
  };
}

function publicKeyFingerprint(publicKey) {
  const der = crypto.createPublicKey(publicKey).export({
    type: "spki",
    format: "der",
  });
  return crypto.createHash("sha256").update(der).digest("hex");
}

function createRsaKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicExponent: 0x10001,
    publicKeyEncoding: {
      type: "pkcs1",
      format: "pem",
    },
    privateKeyEncoding: {
      type: "pkcs1",
      format: "pem",
    },
  });
}

function buildKeyExchangeInitPayload(publicKeyText) {
  return licenseStreamXor(buildKeyExchangeInitRaw(publicKeyText)).toString("base64");
}

function parseKeyExchangeInitResponse(payload) {
  const decoded = Buffer.from(Buffer.isBuffer(payload) ? payload.toString("ascii") : payload, "base64");
  return parseDevicePublicKeyRaw(licenseStreamXor(decoded));
}

function rsaPublicEncrypt(publicKey, payload) {
  return crypto.publicEncrypt(
    {
      key: publicKey,
      padding: crypto.constants.RSA_PKCS1_PADDING,
    },
    Buffer.from(payload)
  );
}

function rsaPrivateDecrypt(privateKey, payload) {
  return crypto.privateDecrypt(
    {
      key: privateKey,
      padding: crypto.constants.RSA_PKCS1_PADDING,
    },
    Buffer.from(payload)
  );
}

function buildKeyExchangeVerifyPayload(devicePublicKey, sessionB = DEFAULT_CLIENT_R2) {
  return rsaPublicEncrypt(devicePublicKey, buildKeyExchangeVerifyRaw(sessionB)).toString("base64");
}

function parseKeyExchangeVerifyResponse(payload, privateKey) {
  const encrypted = Buffer.from(Buffer.isBuffer(payload) ? payload.toString("ascii") : payload, "base64");
  return parseDeviceR1Raw(rsaPrivateDecrypt(privateKey, encrypted));
}

function licenseKeyWords() {
  const words = [];
  for (let offset = 0; offset < 20; offset += 4) {
    words.push(LICENSE_STREAM_KEY.readUInt32BE(offset));
  }
  return words;
}

function sha0LicenseCore(counter) {
  const h = licenseKeyWords();
  const w = new Uint32Array(80);
  w[0] = u32(counter);
  for (let i = 16; i < 80; i += 1) {
    // The DLL uses SHA-0 style message expansion: no SHA-1 rotate-left here.
    w[i] = u32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]);
  }

  let a = h[0];
  let b = h[1];
  let c = h[2];
  let d = h[3];
  let e = h[4];

  for (let i = 0; i < 80; i += 1) {
    let f;
    let k;
    if (i < 20) {
      f = u32((b & c) | (~b & d));
      k = 0x5a827999;
    } else if (i < 40) {
      f = u32(b ^ c ^ d);
      k = 0x6ed9eba1;
    } else if (i < 60) {
      f = u32((b & c) | (b & d) | (c & d));
      k = 0x8f1bbcdc;
    } else {
      f = u32(b ^ c ^ d);
      k = 0xca62c1d6;
    }
    const temp = u32(rol32(a, 5) + f + e + k + w[i]);
    e = d;
    d = c;
    c = ror32(b, 2);
    b = a;
    a = temp;
  }

  return [u32(a + h[0]), u32(b + h[1]), u32(c + h[2]), u32(d + h[3]), u32(e + h[4])];
}

function createLicenseSeedState() {
  const s0 = new Uint32Array(0x208);
  const s1 = new Uint32Array(0x109);
  const s2 = new Uint32Array(0x14);

  for (let i = 0, out = 0; i < 0x1fe; i += 5, out += 5) {
    s0.set(sha0LicenseCore(Math.floor(i / 5)), out);
  }
  let words = sha0LicenseCore(0x66);
  s0[0x1fe] = words[0];
  s0[0x1ff] = words[1];

  words = sha0LicenseCore(0x333);
  s1[0] = words[1];
  s1[1] = words[2];
  s1[2] = words[3];
  s1[3] = words[4];
  for (let i = 4, out = 4; i < 0xfe; i += 5, out += 5) {
    s1.set(sha0LicenseCore(Math.trunc((i + 0x1000) / 5)), out);
  }
  words = sha0LicenseCore(0x366);
  s1[0xfe] = words[0];
  s1[0xff] = words[1];

  words = sha0LicenseCore(0x666);
  s2[0] = words[2];
  s2[1] = words[3];
  s2[2] = words[4];
  for (let i = 3, out = 3; i < 0x0d; i += 5, out += 5) {
    s2.set(sha0LicenseCore(Math.trunc((i + 0x2000) / 5)), out);
  }
  words = sha0LicenseCore(0x669);
  s2[0x0d] = words[0];
  s2[0x0e] = words[1];
  s2[0x0f] = words[2];

  return { s0, s1, s2 };
}

function licenseSeedBlock(state, counter) {
  const { s0, s1, s2 } = state;
  const out = new Uint32Array(0x200);
  let outIndex = 0;

  let v15 = u32(s2[0x0c] ^ counter);
  let v18 = u32(ror32(counter, 8) ^ s2[0x0d]);
  let v5 = u32(rol32(counter, 16) ^ s2[0x0e]);
  let v8 = u32(rol32(counter, 8) ^ s2[0x0f]);

  for (let outer = 0; outer < 2; outer += 1) {
    v18 = u32(v18 + s0[((v15 & 0xffff) >>> 2) & 0x1ff]);
    v5 = u32(v5 + s0[((v18 & 0xffff) >>> 2) & 0x1ff]);
    const v19 = ror32(v18, 9);
    v8 = u32(v8 + s0[((v5 & 0xffff) >>> 2) & 0x1ff]);
    const v6 = ror32(v5, 9);
    const v16 = u32(ror32(v15, 9) + s0[((v8 & 0xffff) >>> 2) & 0x1ff]);
    const v9 = ror32(v8, 9);
    v8 = u32(v19 + s0[((v16 & 0xffff) >>> 2) & 0x1ff]);
    v5 = u32(v6 + s0[((v8 & 0xffff) >>> 2) & 0x1ff]);
    v18 = ror32(v8, 9);
    v8 = u32(v9 + s0[((v5 & 0xffff) >>> 2) & 0x1ff]);
    v5 = ror32(v5, 9);
    v15 = u32(ror32(v16, 9) + s0[((v8 & 0xffff) >>> 2) & 0x1ff]);
    v8 = ror32(v8, 9);

    let s1Index = 0;
    for (let round = 0; round < 0x40; round += 1) {
      const v4 = (v15 & 0xffff) & 0x7fc;
      let v17 = ror32(v15, 9);
      v15 = u32(u32(v18 + s0[v4 >>> 2]) ^ v17);

      const v14 = (v15 & 0xffff) & 0x7fc;
      v18 = ror32(v15, 9);
      v5 = u32(v18 + u32(s0[v14 >>> 2] ^ v5));

      v15 = u32((v4 + v5) & 0xffff07fc);
      let v7 = ror32(v5, 9);
      v8 = u32(u32(v8 + s0[(v15 & 0xffff) >>> 2]) ^ v7);

      v5 = u32((v14 + v8) & 0xffff07fc);
      let v10 = ror32(v8, 9);
      v17 = u32(u32(s0[(v5 & 0xffff) >>> 2] ^ v17) + v10);

      v8 = u32((v15 + v17) & 0xffff07fc);
      v18 = u32(v18 ^ s0[(v8 & 0xffff) >>> 2]);
      v15 = u32((v5 + v18) & 0xffff07fc);

      v7 = u32(v7 + s0[(v15 & 0xffff) >>> 2]);
      v18 = ror32(v18, 9);
      v10 = u32(v10 ^ s0[((v8 + v7) >>> 2) & 0x1ff]);
      v5 = ror32(v7, 9);
      v15 = u32(ror32(v17, 9) + s0[((v15 + v10) >>> 2) & 0x1ff]);
      v8 = ror32(v10, 9);

      out[outIndex] = u32(v18 + s1[s1Index]);
      out[outIndex + 1] = u32(s1[s1Index + 1] ^ v5);
      out[outIndex + 2] = u32(v8 + s1[s1Index + 2]);
      out[outIndex + 3] = u32(s1[s1Index + 3] ^ v15);

      const mixA = round & 1 ? v16 : v9;
      const mixB = round & 1 ? v6 : v19;
      v5 = u32(v5 + mixB);
      v15 = u32(v15 + mixA);

      s1Index += 4;
      outIndex += 4;
    }
  }

  return out;
}

function licenseStreamByte(word) {
  return (word ^ (word >>> 8) ^ (word >>> 16) ^ (word >>> 24)) & 0xff;
}

function licenseStreamXor(buffer) {
  const out = Buffer.from(buffer);
  const state = createLicenseSeedState();
  let block = licenseSeedBlock(state, 0);
  let blockOffset = 0;
  let counter = 1;

  for (let offset = 0; offset < out.length; offset += 1) {
    if (blockOffset > 0x1ff) {
      block = licenseSeedBlock(state, counter);
      counter = u32(counter + 1);
      blockOffset = 0;
    }
    out[offset] ^= licenseStreamByte(block[blockOffset]);
    blockOffset += 1;
  }

  return out;
}

function buildPlainFrame({ command, session = 0, reply = 0, payload = Buffer.alloc(0) }) {
  payload = Buffer.from(payload);
  const zkLength = 8 + payload.length;
  const frame = Buffer.alloc(8 + zkLength);
  WRAPPER_PLAIN.copy(frame, 0);
  frame.writeUInt32LE(zkLength, 4);
  frame.writeUInt16LE(command & 0xffff, 8);
  frame.writeUInt16LE(0, 10);
  frame.writeUInt16LE(session & 0xffff, 12);
  frame.writeUInt16LE(reply & 0xffff, 14);
  payload.copy(frame, 16);
  frame.writeUInt16LE(zkChecksum(frame.subarray(8)), 10);
  return frame;
}

function parseFrame(frame) {
  frame = Buffer.from(frame);
  if (frame.length < 16 || frame[0] !== 0x50 || frame[1] !== 0x50) {
    throw new Error("not a ZK wrapped frame");
  }
  const encrypted = frame[2] === 0x83 && frame[3] === 0x7c;
  const plain = frame[2] === 0x82 && frame[3] === 0x7d;
  if (!encrypted && !plain) {
    throw new Error(`unknown wrapper magic ${frame.subarray(0, 4).toString("hex")}`);
  }
  const length = frame.readUInt32LE(4);
  if (frame.length < 8 + length) {
    throw new Error(`short frame: have ${frame.length}, need ${8 + length}`);
  }
  if (plain && length < 8) {
    throw new Error(`plain frame body is too short: ${length}`);
  }
  if (plain) {
    const bodyForChecksum = Buffer.from(frame.subarray(8, 8 + length));
    const checksum = readU16LE(bodyForChecksum, 2);
    bodyForChecksum.writeUInt16LE(0, 2);
    const actualChecksum = zkChecksum(bodyForChecksum);
    if (checksum !== actualChecksum) {
      throw new Error(`bad frame checksum: expected 0x${checksum.toString(16)}, got 0x${actualChecksum.toString(16)}`);
    }
  }
  return {
    encrypted,
    length,
    command: readU16LE(frame, 8),
    checksum: readU16LE(frame, 10),
    session: readU16LE(frame, 12),
    reply: readU16LE(frame, 14),
    payload: frame.subarray(16, 8 + length),
    body: frame.subarray(8, 8 + length),
  };
}

function deriveAesKeyString(sessionA, sessionB) {
  // These are the masked dwords stored in the DLL crypto object at +4 and +8.
  // The wire handshake sends the unmasked values, then the DLL XORs them with CRYPTO_MASK before storing.
  const a = u32(sessionA ^ CRYPTO_MASK);
  const b = u32(sessionB ^ CRYPTO_MASK);
  const part1 = u32(a ^ b);
  const part2 = u32((a << 8) ^ b);
  const part3 = u32((b << 8) ^ a);
  return `${part1}.${part2}.${part3}`;
}

function aesKeyFromSession(sessionA, sessionB) {
  const key = Buffer.alloc(32);
  Buffer.from(deriveAesKeyString(sessionA, sessionB), "ascii").copy(key);
  return key;
}

function aesTransform({ input, key, decrypt = false, mode = "cbc" }) {
  const algorithm = mode === "ecb" ? "aes-256-ecb" : "aes-256-cbc";
  const iv = mode === "ecb" ? null : AES_IV;
  const cipher = decrypt ? crypto.createDecipheriv(algorithm, key, iv) : crypto.createCipheriv(algorithm, key, iv);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(input), cipher.final()]);
}

function encryptPayload(payload, sessionA, sessionB, { mode = "cbc" } = {}) {
  payload = Buffer.from(payload);
  const encryptedLength = Math.floor((payload.length + 0x19) / 16) * 16;
  const inner = Buffer.alloc(encryptedLength);
  PAYLOAD_MAGIC.copy(inner, 0);
  inner.writeUInt32LE(payload.length, 2);
  payload.copy(inner, 6);
  inner.writeUInt32LE(vendorCrc32(payload), 6 + payload.length);
  return aesTransform({
    input: inner.subarray(0, encryptedLength),
    key: aesKeyFromSession(sessionA, sessionB),
    mode,
  });
}

function decryptPayload(encryptedPayload, sessionA, sessionB, { mode = "cbc" } = {}) {
  encryptedPayload = Buffer.from(encryptedPayload);
  if (encryptedPayload.length % 16 !== 0) {
    throw new Error("encrypted payload length is not AES block aligned");
  }
  const inner = aesTransform({
    input: encryptedPayload,
    key: aesKeyFromSession(sessionA, sessionB),
    decrypt: true,
    mode,
  });
  if (inner[0] !== 0xaa || inner[1] !== 0xbb) {
    throw new Error(`bad decrypted payload magic ${inner.subarray(0, 2).toString("hex")}`);
  }
  const length = inner.readUInt32LE(2);
  if (6 + length + 4 > inner.length) {
    throw new Error(`decrypted payload length ${length} exceeds container size ${inner.length}`);
  }
  const payload = inner.subarray(6, 6 + length);
  const expectedCrc = inner.readUInt32LE(6 + length);
  const actualCrc = vendorCrc32(payload);
  if (expectedCrc !== actualCrc) {
    throw new Error(`bad vendor crc: expected 0x${expectedCrc.toString(16)}, got 0x${actualCrc.toString(16)}`);
  }
  return payload;
}

function buildEncryptedFrame({ plainFrame, sessionA, sessionB, mode = "cbc" }) {
  const parsed = parseFrame(plainFrame);
  if (parsed.encrypted) {
    throw new Error("frame is already encrypted");
  }
  const encryptedPayload = encryptPayload(plainFrame.subarray(8), sessionA, sessionB, { mode });
  const frame = Buffer.alloc(8 + encryptedPayload.length);
  WRAPPER_CRYPT.copy(frame, 0);
  frame.writeUInt32LE(encryptedPayload.length, 4);
  encryptedPayload.copy(frame, 8);
  return frame;
}

function decryptEncryptedFrame({ encryptedFrame, sessionA, sessionB, mode = "cbc" }) {
  const wrapper = Buffer.from(encryptedFrame);
  if (wrapper.length < 8 || wrapper[2] !== 0x83 || wrapper[3] !== 0x7c) {
    throw new Error("not an encrypted wrapper");
  }
  const encryptedLength = wrapper.readUInt32LE(4);
  if (wrapper.length < 8 + encryptedLength) {
    throw new Error(`short encrypted wrapper: have ${wrapper.length}, need ${8 + encryptedLength}`);
  }
  const plainBody = decryptPayload(wrapper.subarray(8, 8 + encryptedLength), sessionA, sessionB, { mode });
  const frame = Buffer.alloc(8 + plainBody.length);
  WRAPPER_PLAIN.copy(frame, 0);
  frame.writeUInt32LE(plainBody.length, 4);
  plainBody.copy(frame, 8);
  return frame;
}

function summarizeFrame(frame) {
  const parsed = parseFrame(frame);
  return {
    encrypted: parsed.encrypted,
    length: parsed.length,
    command: parsed.command,
    checksum: `0x${parsed.checksum.toString(16).padStart(4, "0")}`,
    session: parsed.session,
    reply: parsed.reply,
    payloadLength: parsed.payload.length,
    payloadHex: parsed.payload.toString("hex"),
  };
}

if (require.main === module) {
  const command = Number(process.argv[2] || CMD_CONNECT);
  const frame = buildPlainFrame({ command, session: 0, reply: 0 });
  console.log(JSON.stringify(summarizeFrame(frame), null, 2));
  console.log(frame.toString("hex"));
}

module.exports = {
  CMD_ACK_ERROR,
  CMD_ACK_OK,
  CMD_CONNECT,
  CRYPTO_MASK,
  DEFAULT_CLIENT_R2,
  CMD_KEY_EXCHANGE_COMPLETE,
  CMD_KEY_EXCHANGE_INIT,
  CMD_KEY_EXCHANGE_VERIFY,
  WRAPPER_CRYPT,
  WRAPPER_PLAIN,
  aesKeyFromSession,
  appendVendorCrc,
  buildEncryptedFrame,
  buildKeyExchangeInitRaw,
  buildKeyExchangeInitPayload,
  buildKeyExchangeVerifyPayload,
  buildKeyExchangeVerifyRaw,
  buildPlainFrame,
  createRsaKeyPair,
  decryptEncryptedFrame,
  decryptPayload,
  deriveAesKeyString,
  encryptPayload,
  licenseStreamXor,
  parseDevicePublicKeyRaw,
  parseDeviceR1Raw,
  parseFrame,
  parseHandshakeContainerRaw,
  parseKeyExchangeInitResponse,
  parseKeyExchangeVerifyResponse,
  publicKeyFingerprint,
  summarizeFrame,
  vendorCrc32,
  verifyVendorCrc,
  zkChecksum,
};

"use strict";

const { ZkValidationError } = require("./errors");

function parseInteger(value, label, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < min || number > max) {
    throw new ZkValidationError(`${label} must be an integer from ${min} to ${max}`, { value });
  }
  return number;
}

function writeCString(target, offset, length, value, label) {
  const bytes = Buffer.from(value == null ? "" : String(value), "latin1");
  if (bytes.length >= length) {
    throw new ZkValidationError(`${label} is too long`, { maxBytes: length - 1, actualBytes: bytes.length });
  }
  bytes.copy(target, offset);
}

function uint32Payload(value, label = "value") {
  const payload = Buffer.alloc(4);
  payload.writeUInt32LE(parseInteger(value, label, { max: 0xffffffff }) >>> 0, 0);
  return payload;
}

function userSnPayload(uid) {
  const payload = Buffer.alloc(2);
  payload.writeUInt16LE(parseInteger(uid, "uid", { max: 0xffff }), 0);
  return payload;
}

function buildUserInfo(record) {
  const payload = Buffer.alloc(72);
  const uid = parseInteger(record.uid, "uid", { max: 0xffff });
  payload.writeUInt16LE(uid, 0);
  payload.writeUInt8(parseInteger(record.privilege ?? 0, "privilege", { max: 0xff }), 2);
  writeCString(payload, 3, 8, record.password || "", "password");
  writeCString(payload, 11, 24, record.name || "", "name");
  const cardNo = record.cardNo === undefined || record.cardNo === "" ? 0 : parseInteger(record.cardNo, "cardNo", { max: 0xffffffff });
  payload.writeUInt32LE(cardNo >>> 0, 35);
  payload.writeUInt8(parseInteger(record.enabled ?? 1, "enabled", { max: 1 }), 39);
  payload.writeUInt8(1, 42);
  payload.writeUInt8(parseInteger(record.group ?? 1, "group", { max: 0xff }), 44);
  writeCString(payload, 48, 16, record.userId ?? uid, "userId");
  return payload;
}

function buildUserGroup(record) {
  const payload = Buffer.alloc(5);
  payload.writeUInt16LE(parseInteger(record.uid, "uid", { max: 0xffff }), 0);
  payload.writeUInt8(parseInteger(record.group ?? 1, "group", { max: 0xff }), 4);
  return payload;
}

function buildVerify(record) {
  const payload = Buffer.alloc(24);
  payload.writeUInt16LE(parseInteger(record.uid, "uid", { max: 0xffff }), 0);
  payload.writeUInt8(parseInteger(record.privilege ?? 0, "privilege", { max: 0xff }), 2);
  return payload;
}

function buildDeleteFingerprint(userId, fingerIndex) {
  const payload = Buffer.alloc(25);
  writeCString(payload, 0, 24, userId, "userId");
  payload.writeUInt8(parseInteger(fingerIndex, "fingerIndex", { max: 9 }), 24);
  return payload;
}

function getTemplate(record) {
  if (Buffer.isBuffer(record.template)) return Buffer.from(record.template);
  if (record.templateHex) return Buffer.from(String(record.templateHex).replace(/\s+/g, ""), "hex");
  if (record.templateBase64) return Buffer.from(String(record.templateBase64), "base64");
  return null;
}

function buildFingerprintCommit(record, template) {
  const payload = Buffer.alloc(6);
  payload.writeUInt16LE(parseInteger(record.uid, "uid", { max: 0xffff }), 0);
  payload.writeUInt8(parseInteger(record.fingerIndex, "fingerIndex", { max: 9 }), 2);
  payload.writeUInt8(parseInteger(record.valid ?? 1, "valid", { max: 1 }), 3);
  payload.writeUInt16LE(template.length, 4);
  return payload;
}

module.exports = {
  buildDeleteFingerprint,
  buildFingerprintCommit,
  buildUserGroup,
  buildUserInfo,
  buildVerify,
  getTemplate,
  parseInteger,
  uint32Payload,
  userSnPayload,
  writeCString,
};

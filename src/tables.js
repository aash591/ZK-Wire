"use strict";

const crypto = require("crypto");
const { unpackZkTime } = require("./time");

function readCString(buffer, offset, length) {
  const end = Math.min(buffer.length, offset + length);
  let zero = end;
  for (let i = offset; i < end; i += 1) {
    if (buffer[i] === 0) {
      zero = i;
      break;
    }
  }
  return buffer.subarray(offset, zero).toString("latin1").trim();
}

function parseUserRecord(record, index, { includeRaw = true, copyRaw = true } = {}) {
  const cardNo = record.readUInt32LE(35);
  const row = {
    index,
    uid: record.readUInt16LE(0),
    userId: readCString(record, 48, 16),
    privilege: record.readUInt8(2),
    password: readCString(record, 3, 8),
    name: readCString(record, 11, 24),
    enabled: record.readUInt8(39),
    group: record.readUInt8(44),
    cardNo: cardNo === 0 ? "" : String(cardNo),
  };
  if (includeRaw) row.raw = copyRaw ? Buffer.from(record) : record;
  return row;
}

function parseUsersTable(buffer, { includeRaw = true, copyRaw = true } = {}) {
  const payloadLength = buffer.readUInt32LE(0);
  if (payloadLength !== buffer.length - 4 || payloadLength % 72 !== 0) {
    throw new Error(`unexpected users table length: header=${payloadLength}, filePayload=${buffer.length - 4}`);
  }
  const rows = [];
  for (let offset = 4, index = 0; offset < buffer.length; offset += 72, index += 1) {
    const record = buffer.subarray(offset, offset + 72);
    rows.push(parseUserRecord(record, index, { includeRaw, copyRaw }));
  }
  return rows;
}

function parseAttendanceRecord(record, index, { includeRaw = true, copyRaw = true } = {}) {
  const packedTime = record.readUInt32LE(27);
  const timestamp = unpackZkTime(packedTime);
  const row = {
    index,
    recordId: record.readUInt16LE(0),
    userId: readCString(record, 2, 24),
    verifyMode: record.readUInt8(26),
    timestamp,
    packedTime,
    status: record.readUInt8(31),
  };
  if (includeRaw) row.raw = copyRaw ? Buffer.from(record) : record;
  return row;
}

function parseAttendanceTable(buffer, { includeRaw = true, copyRaw = true } = {}) {
  const payloadLength = buffer.readUInt32LE(0);
  if (payloadLength !== buffer.length - 4 || payloadLength % 40 !== 0) {
    throw new Error(`unexpected attendance table length: header=${payloadLength}, filePayload=${buffer.length - 4}`);
  }
  const rows = [];
  for (let offset = 4, index = 0; offset < buffer.length; offset += 40, index += 1) {
    const record = buffer.subarray(offset, offset + 40);
    rows.push(parseAttendanceRecord(record, index, { includeRaw, copyRaw }));
  }
  return rows;
}

function parseFingerprintRecord(record, index, offset, userIdByUid = new Map(), { includeTemplate = true, copyTemplate = true } = {}) {
  const recordLength = record.readUInt16LE(0);
  if (recordLength < 6 || recordLength > record.length) {
    throw new Error(`invalid fingerprint record length ${recordLength} at ${offset}`);
  }
  const uid = record.readUInt16LE(2);
  const template = record.subarray(6, recordLength);
  const row = {
    index,
    offset,
    recordLength,
    uid,
    userId: userIdByUid.get(uid) || "",
    fingerIndex: record.readUInt8(4),
    valid: record.readUInt8(5),
    templateLength: template.length,
    templateSignatureHex: template.subarray(0, 6).toString("hex"),
    templateSha256: crypto.createHash("sha256").update(template).digest("hex"),
  };
  if (includeTemplate) row.template = copyTemplate ? Buffer.from(template) : template;
  return row;
}

function parseFingerprintTable(buffer, userIdByUid = new Map(), { includeTemplate = true, copyTemplate = true } = {}) {
  const payloadLength = buffer.readUInt32LE(0);
  if (payloadLength !== buffer.length - 4) {
    throw new Error(`unexpected fingerprint table length: header=${payloadLength}, filePayload=${buffer.length - 4}`);
  }
  const rows = [];
  for (let offset = 4; offset < buffer.length; ) {
    if (offset + 6 > buffer.length) throw new Error(`truncated fingerprint record at ${offset}`);
    const recordLength = buffer.readUInt16LE(offset);
    if (recordLength < 6 || offset + recordLength > buffer.length) {
      throw new Error(`invalid fingerprint record length ${recordLength} at ${offset}`);
    }
    rows.push(
      parseFingerprintRecord(buffer.subarray(offset, offset + recordLength), rows.length, offset, userIdByUid, {
        includeTemplate,
        copyTemplate,
      })
    );
    offset += recordLength;
  }
  return rows;
}

module.exports = {
  parseAttendanceRecord,
  parseAttendanceTable,
  parseFingerprintRecord,
  parseFingerprintTable,
  parseUserRecord,
  parseUsersTable,
  readCString,
};

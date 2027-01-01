"use strict";

const { parseInteger } = require("./payloads");

function makeOldCommKey(password, sessionId, ticks = 50) {
  const key = parseInteger(password || 0, "password", { max: 0xffffffff });
  let mixed = 0;
  for (let i = 0; i < 32; i += 1) {
    mixed = ((mixed << 1) | ((key & (1 << i)) ? 1 : 0)) >>> 0;
  }
  mixed = (mixed + (sessionId & 0xffff)) >>> 0;

  const step1 = Buffer.alloc(4);
  step1.writeUInt32LE(mixed, 0);
  step1[0] ^= "Z".charCodeAt(0);
  step1[1] ^= "K".charCodeAt(0);
  step1[2] ^= "S".charCodeAt(0);
  step1[3] ^= "O".charCodeAt(0);

  const step2 = Buffer.alloc(4);
  step2.writeUInt16LE(step1.readUInt16LE(2), 0);
  step2.writeUInt16LE(step1.readUInt16LE(0), 2);

  const mask = ticks & 0xff;
  return Buffer.from([step2[0] ^ mask, step2[1] ^ mask, mask, step2[3] ^ mask]);
}

module.exports = {
  makeOldCommKey,
};

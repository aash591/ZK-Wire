"use strict";

const framing = require("./framing");
const { COMMANDS, TABLES } = require("./constants");
const { FrameTransport, connectTcp } = require("./transport");
const { assertAck, ZkAuthenticationError, ZkCommandError, ZkProtocolError } = require("./errors");
const { makeOldCommKey } = require("./auth");
const { packZkTime, unpackZkTime } = require("./time");
const {
  buildDeleteFingerprint,
  buildFingerprintCommit,
  buildUserGroup,
  buildUserInfo,
  buildVerify,
  getTemplate,
  parseInteger,
  uint32Payload,
  userSnPayload,
} = require("./payloads");
const {
  parseAttendanceRecord,
  parseAttendanceTable,
  parseFingerprintRecord,
  parseFingerprintTable,
  parseUserRecord,
  parseUsersTable,
} = require("./tables");

const DEFAULT_CHUNK_SIZE = 0xffc0;
const DEFAULT_SECURE_CHALLENGE = Buffer.from(
  "a7586e10c64b59e4b7453c085cf0810d3b303348acaa2b55d686c49255916091b3f60001",
  "hex"
);

function parseDataQueryAck(payload) {
  if (payload.length < 13) throw new ZkProtocolError(`short data query ACK: ${payload.length}`);
  return {
    status: payload.readUInt8(0),
    totalBytes: payload.readUInt32LE(1),
    repeatedTotalBytes: payload.readUInt32LE(5),
    token: payload.readUInt32LE(9),
  };
}

function parseStatus(payload) {
  const dwords = [];
  for (let offset = 0; offset + 4 <= payload.length; offset += 4) dwords.push(payload.readUInt32LE(offset));
  const u32 = (offset) => (payload.length >= offset + 4 ? payload.readUInt32LE(offset) : null);
  return {
    raw: payload,
    dwords,
    userCount: u32(16),
    fingerprintCount: u32(24),
    attendanceLogCount: u32(32),
    operationLogCount: u32(40),
    adminCount: u32(48),
    passwordCount: u32(52),
    fingerprintCapacity: u32(56),
    userCapacity: u32(60),
    attendanceLogCapacity: u32(64),
    remainingFingerprintCapacity: u32(68),
    remainingUserCapacity: u32(72),
    remainingAttendanceLogCapacity: u32(76),
    faceCount: u32(80),
    faceCapacity: u32(88),
  };
}

function normalizeFingerprint(fingerprint, label = "expectedDevicePublicKeyFingerprint") {
  const normalized = String(fingerprint || "")
    .trim()
    .replace(/^sha256[:=]/i, "")
    .replace(/[\s:-]/g, "")
    .toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(normalized)) {
    throw new ZkProtocolError(`${label} must be a SHA-256 hex fingerprint`);
  }
  return normalized;
}

class ZktecoClient {
  constructor({
    host,
    port = 4370,
    password = "",
    timeoutMs = 8000,
    maxFrameBytes = 16 * 1024 * 1024,
    expectedDevicePublicKeyFingerprint = null,
    socketFactory = null,
    logger = null,
  } = {}) {
    if (!host) throw new ZkProtocolError("host is required");
    this.host = host;
    this.port = port;
    this.password = password;
    this.timeoutMs = timeoutMs;
    this.maxFrameBytes = maxFrameBytes;
    this.expectedDevicePublicKeyFingerprint = expectedDevicePublicKeyFingerprint
      ? normalizeFingerprint(expectedDevicePublicKeyFingerprint)
      : null;
    this.socketFactory = socketFactory;
    this.logger = logger;

    this.socket = null;
    this.transport = null;
    this.session = 0;
    this.reply = 0;
    this.secure = false;
    this.maskedSessionA = 0;
    this.maskedSessionB = framing.DEFAULT_CLIENT_R2 ^ framing.CRYPTO_MASK;
    this.keys = null;
    this.devicePublicKey = null;
    this.devicePublicKeyFingerprint = null;
    this.protocolTail = Promise.resolve();
  }

  static async connect(options) {
    const client = new ZktecoClient(options);
    await client.connect();
    return client;
  }

  async connect() {
    if (this.transport && !this.transport.closed) {
      throw new ZkProtocolError("client is already connected");
    }
    this.session = 0;
    this.reply = 0;
    this.secure = false;
    this.keys = null;
    this.devicePublicKey = null;
    this.devicePublicKeyFingerprint = null;
    this.socket = this.socketFactory
      ? await this.socketFactory({ host: this.host, port: this.port, timeoutMs: this.timeoutMs })
      : await connectTcp({ host: this.host, port: this.port, timeoutMs: this.timeoutMs });
    this.transport = new FrameTransport(this.socket, {
      timeoutMs: this.timeoutMs,
      maxFrameBytes: this.maxFrameBytes,
    });
    try {
      await this.#handshake();
      return this;
    } catch (error) {
      this.transport.destroy();
      this.transport = null;
      this.socket = null;
      throw error;
    }
  }

  async close({ protocolExit = true, timeoutMs = 1000 } = {}) {
    const transport = this.transport;
    if (!transport) return;
    let timer;
    try {
      // Do not queue a protocol exit behind a failed/hung operation. Destruction rejects
      // every pending read immediately and releases the physical device connection.
      if (protocolExit && !transport.closed && transport.waiters.length === 0) {
        await Promise.race([
          this.command(COMMANDS.CMD_EXIT),
          new Promise((resolve) => { timer = setTimeout(resolve, timeoutMs); }),
        ]);
      }
    } catch {
      // Closing the TCP socket is sufficient during shutdown.
    } finally {
      clearTimeout(timer);
      transport.close();
    }
  }

  nextReply() {
    this.reply = (this.reply + 1) & 0xffff;
    return this.reply;
  }

  async #sendPlain(command, payload = Buffer.alloc(0), { useNextReply = true } = {}) {
    const frame = framing.buildPlainFrame({
      command,
      session: this.session,
      reply: useNextReply ? this.nextReply() : this.reply,
      payload,
    });
    await this.transport.write(frame);
    return frame;
  }

  async #readPlain() {
    const frame = await this.transport.readFrame();
    const parsed = framing.parseFrame(frame);
    this.session = parsed.session || this.session;
    this.reply = parsed.reply;
    this.#log("response", {
      command: parsed.command,
      payloadLength: parsed.payload.length,
      reply: parsed.reply,
      secure: false,
    });
    return { frame, parsed };
  }

  async #sendSecure(command, payload = Buffer.alloc(0)) {
    const plainFrame = framing.buildPlainFrame({
      command,
      session: this.session,
      reply: this.nextReply(),
      payload,
    });
    const encryptedFrame = framing.buildEncryptedFrame({
      plainFrame,
      sessionA: this.maskedSessionA,
      sessionB: this.maskedSessionB,
    });
    await this.transport.write(encryptedFrame);
    return encryptedFrame;
  }

  async #readSecure() {
    const encryptedFrame = await this.transport.readFrame();
    const frame = framing.decryptEncryptedFrame({
      encryptedFrame,
      sessionA: this.maskedSessionA,
      sessionB: this.maskedSessionB,
    });
    const parsed = framing.parseFrame(frame);
    this.session = parsed.session || this.session;
    this.reply = parsed.reply;
    this.#log("response", {
      command: parsed.command,
      payloadLength: parsed.payload.length,
      reply: parsed.reply,
      secure: true,
    });
    return { encryptedFrame, frame, parsed };
  }

  async #commandUnlocked(command, payload = Buffer.alloc(0)) {
    this.#log("command", { command, payloadLength: payload.length, secure: this.secure });
    if (this.secure) {
      await this.#sendSecure(command, payload);
      return this.#readSecure();
    }
    await this.#sendPlain(command, payload);
    return this.#readPlain();
  }

  async #acquireProtocolLock() {
    const previous = this.protocolTail;
    let release;
    this.protocolTail = new Promise((resolve) => {
      release = resolve;
    });
    await previous;
    return release;
  }

  async command(command, payload = Buffer.alloc(0)) {
    const release = await this.#acquireProtocolLock();
    try {
      return await this.#commandUnlocked(command, payload);
    } finally {
      release();
    }
  }

  async #handshake() {
    await this.#sendPlain(COMMANDS.CMD_CONNECT, Buffer.alloc(0), { useNextReply: false });
    let response = await this.#readPlain();

    if (response.parsed.command === COMMANDS.CMD_ACK_OK) {
      this.#assertPinningSupported(false);
      return false;
    }

    if (response.parsed.command === COMMANDS.CMD_ACK_UNAUTH) {
      const authPayload = makeOldCommKey(this.password || 0, this.session);
      await this.#sendPlain(COMMANDS.CMD_AUTH, authPayload);
      response = await this.#readPlain();
      if (response.parsed.command === COMMANDS.CMD_ACK_UNAUTH) {
        throw new ZkAuthenticationError("device authentication failed");
      }
      assertAck(response, "old/plain authentication", COMMANDS.CMD_ACK_OK);
      this.#assertPinningSupported(false);
      return false;
    }

    if (response.parsed.command !== COMMANDS.CMD_NEWPROTO_REQUIRED) {
      throw new ZkProtocolError(`unexpected connect response ${response.parsed.command}`);
    }

    this.keys = framing.createRsaKeyPair();
    await this.#sendPlain(
      COMMANDS.CMD_KEY_EXCHANGE_INIT,
      Buffer.from(framing.buildKeyExchangeInitPayload(this.keys.publicKey), "ascii")
    );
    response = await this.#readPlain();
    assertAck(response, "key exchange init", COMMANDS.CMD_ACK_OK);
    const deviceKey = framing.parseKeyExchangeInitResponse(response.parsed.payload);
    this.#verifyDevicePublicKey(deviceKey.publicKey);

    await this.#sendPlain(
      COMMANDS.CMD_KEY_EXCHANGE_VERIFY,
      Buffer.from(framing.buildKeyExchangeVerifyPayload(deviceKey.publicKey), "ascii")
    );
    response = await this.#readPlain();
    assertAck(response, "key exchange verify", COMMANDS.CMD_ACK_OK);
    const r1 = framing.parseKeyExchangeVerifyResponse(response.parsed.payload, this.keys.privateKey);
    this.maskedSessionA = r1.sessionA;

    await this.#sendPlain(COMMANDS.CMD_KEY_EXCHANGE_COMPLETE, Buffer.alloc(4));
    response = await this.#readPlain();
    assertAck(response, "key exchange complete", COMMANDS.CMD_ACK_OK);
    this.secure = true;
    return true;
  }

  #assertPinningSupported(supported) {
    if (!supported && this.expectedDevicePublicKeyFingerprint) {
      throw new ZkProtocolError("device public-key pinning requires the encrypted new protocol");
    }
  }

  #verifyDevicePublicKey(publicKey) {
    this.devicePublicKey = publicKey;
    this.devicePublicKeyFingerprint = framing.publicKeyFingerprint(publicKey);
    if (
      this.expectedDevicePublicKeyFingerprint &&
      this.devicePublicKeyFingerprint !== this.expectedDevicePublicKeyFingerprint
    ) {
      throw new ZkAuthenticationError("device public-key fingerprint mismatch", {
        expected: this.expectedDevicePublicKeyFingerprint,
        actual: this.devicePublicKeyFingerprint,
      });
    }
  }

  async eTimeTrackInit(payload = DEFAULT_SECURE_CHALLENGE) {
    const response = await this.command(COMMANDS.CMD_NEWPROTO_SECURE_CHALLENGE, payload);
    assertAck(response, "eTimeTrack secure challenge", COMMANDS.CMD_ACK_OK);
  }

  async status() {
    await this.#disableDevice();
    try {
      const response = await this.command(COMMANDS.CMD_GET_FREE_SIZES);
      assertAck(response, "status", COMMANDS.CMD_ACK_OK);
      return parseStatus(response.parsed.payload);
    } finally {
      await this.#enableDevice();
    }
  }

  async getTime() {
    const response = await this.command(COMMANDS.CMD_GET_TIME);
    assertAck(response, "get time", COMMANDS.CMD_ACK_OK);
    if (response.parsed.payload.length < 4) {
      throw new ZkProtocolError(`get time returned short payload: ${response.parsed.payload.length}`);
    }
    return unpackZkTime(response.parsed.payload.readUInt32LE(0));
  }

  async setTime(date = new Date()) {
    const payload = uint32Payload(packZkTime(date), "packed time");
    const response = await this.command(COMMANDS.CMD_SET_TIME, payload);
    assertAck(response, "set time", COMMANDS.CMD_ACK_OK);
    await this.refreshData();
    return this.getTime();
  }

  async firmwareVersion() {
    const response = await this.command(COMMANDS.CMD_GET_VERSION);
    assertAck(response, "firmware version", COMMANDS.CMD_ACK_OK);
    return response.parsed.payload.toString("latin1").replace(/\0+$/, "");
  }

  async *iterTableChunks(tableSpec, { chunkSize = DEFAULT_CHUNK_SIZE, maxBytes = 64 * 1024 * 1024 } = {}) {
    const spec = typeof tableSpec === "string" ? TABLES[tableSpec] : tableSpec;
    if (!spec) throw new ZkProtocolError(`unknown table ${tableSpec}`);
    if (!Number.isInteger(chunkSize) || chunkSize < 1) {
      throw new ZkProtocolError(`chunkSize must be a positive integer, got ${chunkSize}`);
    }
    if (!Number.isInteger(maxBytes) || maxBytes < 0) {
      throw new ZkProtocolError(`maxBytes must be a non-negative integer, got ${maxBytes}`);
    }
    const release = await this.#acquireProtocolLock();
    try {
      const query = Buffer.from([0x01, spec.table, 0x00, spec.subtype, 0, 0, 0, 0, 0, 0, 0]);
      const start = await this.#commandUnlocked(COMMANDS.CMD_DATA_WRRQ, query);

      if (start.parsed.command === COMMANDS.CMD_DATA) {
        if (start.parsed.payload.length > maxBytes) {
          throw new ZkProtocolError(`table too large: ${start.parsed.payload.length}`);
        }
        yield {
          offset: 0,
          length: start.parsed.payload.length,
          totalBytes: start.parsed.payload.length,
          chunk: start.parsed.payload,
        };
        return;
      }

      assertAck(start, `download ${spec.name}`, COMMANDS.CMD_ACK_OK);
      const info = parseDataQueryAck(start.parsed.payload);
      let completed = false;
      try {
        if (info.status !== 0) throw new ZkProtocolError(`table query returned status ${info.status}`);
        if (info.totalBytes > maxBytes) throw new ZkProtocolError(`table too large: ${info.totalBytes}`);

        for (let offset = 0; offset < info.totalBytes; offset += chunkSize) {
          const length = Math.min(chunkSize, info.totalBytes - offset);
          const chunk = await this.#readDataChunk(offset, length);
          yield { offset, length: chunk.length, totalBytes: info.totalBytes, chunk };
        }
        completed = true;
      } finally {
        try {
          const end = await this.#commandUnlocked(COMMANDS.CMD_FREE_DATA);
          assertAck(end, "finish table download", COMMANDS.CMD_ACK_OK);
        } catch (cleanupError) {
          if (completed) throw cleanupError;
        }
      }
    } finally {
      release();
    }
  }

  async downloadTable(
    tableSpec,
    { chunkSize = DEFAULT_CHUNK_SIZE, maxBytes = 64 * 1024 * 1024, onChunk, collect = true } = {}
  ) {
    const chunks = collect ? [] : null;
    let chunkCount = 0;
    let bytesRead = 0;
    let totalBytes = 0;

    for await (const chunkInfo of this.iterTableChunks(tableSpec, { chunkSize, maxBytes })) {
      const { chunk } = chunkInfo;
      chunkCount += 1;
      bytesRead += chunk.length;
      totalBytes = chunkInfo.totalBytes;
      if (onChunk) await onChunk(chunkInfo);
      if (collect) chunks.push(chunk);
    }

    if (!collect) return { totalBytes, bytesRead, chunkCount };
    return Buffer.concat(chunks, totalBytes);
  }

  async downloadUsers({ includeRaw = false, ...downloadOptions } = {}) {
    return parseUsersTable(await this.downloadTable("users", { ...downloadOptions, collect: true }), { includeRaw });
  }

  async *iterUsers({ includeRaw = false, ...downloadOptions } = {}) {
    yield* this.#iterFixedTableRows("users", 72, parseUserRecord, { includeRaw }, downloadOptions);
  }

  async findUser(target, options) {
    const users = await this.downloadUsers(options);
    const targetText = String(target);
    const user = users.find((item) => String(item.userId) === targetText)
      ?? users.find((item) => String(item.uid) === targetText);
    if (!user) throw new ZkCommandError(`user not found: ${targetText}`, { target: targetText });
    return user;
  }

  async downloadAttendance({ includeRaw = false, ...downloadOptions } = {}) {
    try {
      return parseAttendanceTable(await this.downloadTable("attendance", { ...downloadOptions, collect: true }), { includeRaw });
    } catch (error) {
      if (await this.#isEmptyAttendanceResponse(error)) return [];
      throw error;
    }
  }

  async *iterAttendance({ includeRaw = false, ...downloadOptions } = {}) {
    try {
      yield* this.#iterFixedTableRows("attendance", 40, parseAttendanceRecord, { includeRaw }, downloadOptions);
    } catch (error) {
      if (!await this.#isEmptyAttendanceResponse(error)) throw error;
    }
  }

  async #isEmptyAttendanceResponse(error) {
    if (!(error instanceof ZkCommandError) || error.details?.command !== 4989) return false;
    try {
      return (await this.status()).attendanceLogCount === 0;
    } catch {
      return false;
    }
  }

  async downloadFingerprints({ includeTemplate = true, ...downloadOptions } = {}) {
    const users = await this.downloadUsers({ ...downloadOptions, includeRaw: false });
    const userIdByUid = new Map(users.map((user) => [user.uid, user.userId]));
    const fpData = await this.downloadTable("fingerprints", { ...downloadOptions, collect: true });
    return parseFingerprintTable(fpData, userIdByUid, { includeTemplate });
  }

  async *iterFingerprints({ includeTemplate = true, userIdByUid = null, ...downloadOptions } = {}) {
    const userIdMap =
      userIdByUid instanceof Map
        ? userIdByUid
        : new Map((await this.downloadUsers({ ...downloadOptions, includeRaw: false })).map((user) => [user.uid, user.userId]));
    yield* this.#iterFingerprintRows(userIdMap, { includeTemplate }, downloadOptions);
  }

  async uploadUser(record, { replaceFingerprint = false } = {}) {
    const template = getTemplate(record);
    const steps = [
      [COMMANDS.CMD_USER_WRQ, buildUserInfo(record), "write user"],
      [COMMANDS.CMD_USERGRP_WRQ, buildUserGroup(record), "write user group"],
      [COMMANDS.CMD_VERIFY_WRQ, buildVerify(record), "write verify flags"],
    ];

    if (template) {
      if (replaceFingerprint) {
        steps.push([
          COMMANDS.CMD_DEL_FPTMP,
          buildDeleteFingerprint(record.userId ?? record.uid, record.fingerIndex),
          "delete existing fingerprint",
        ]);
      }
      steps.push(
        [COMMANDS.CMD_PREPARE_DATA, uint32Payload(template.length, "template length"), "start template upload"],
        [COMMANDS.CMD_DATA, template, "send template"],
        [COMMANDS.CMD_CHECKSUM_BUFFER, Buffer.alloc(0), "checksum template"],
        [COMMANDS.CMD_TMP_WRITE, buildFingerprintCommit(record, template), "commit template"],
        [COMMANDS.CMD_FREE_DATA, Buffer.alloc(0), "finish template upload"]
      );
    }

    await this.#uploadSteps(steps);
  }

  async uploadFingerprint(record) {
    const template = getTemplate(record);
    if (!template || template.length === 0) throw new ZkProtocolError("fingerprint template is empty");
    // Build all payloads before changing any device state.
    const commit = buildFingerprintCommit(record, template);
    await this.#uploadSteps([
      [COMMANDS.CMD_PREPARE_DATA, uint32Payload(template.length, "template length"), "start template upload"],
      [COMMANDS.CMD_DATA, template, "send template"],
      [COMMANDS.CMD_CHECKSUM_BUFFER, Buffer.alloc(0), "checksum template"],
      [COMMANDS.CMD_TMP_WRITE, commit, "commit template"],
      [COMMANDS.CMD_FREE_DATA, Buffer.alloc(0), "finish template upload"],
    ]);
  }

  async #uploadSteps(steps) {
    const release = await this.#acquireProtocolLock();
    let prepared = false;
    try {
      for (const [command, payload, label] of steps) {
        const response = await this.#commandUnlocked(command, payload);
        assertAck(response, label, COMMANDS.CMD_ACK_OK);
        if (command === COMMANDS.CMD_PREPARE_DATA) prepared = true;
        if (command === COMMANDS.CMD_FREE_DATA) prepared = false;
      }
      const refreshed = await this.#commandUnlocked(COMMANDS.CMD_REFRESHDATA);
      assertAck(refreshed, "refresh data", COMMANDS.CMD_ACK_OK);
    } finally {
      try {
        if (prepared && !this.transport.closed) {
          await this.#commandUnlocked(COMMANDS.CMD_FREE_DATA).catch(() => undefined);
        }
      } finally {
        release();
      }
    }
  }

  async deleteUser(target, { verify = true } = {}) {
    const user = await this.findUser(target);
    const response = await this.command(COMMANDS.CMD_DELETE_USER, userSnPayload(user.uid));
    assertAck(response, "delete user", COMMANDS.CMD_ACK_OK);
    await this.refreshData();

    if (verify) {
      const users = await this.downloadUsers();
      const stillExists = users.find(
        (item) => item.uid === user.uid || String(item.userId) === String(user.userId)
      );
      if (stillExists) {
        throw new ZkCommandError(`delete user verification failed for ${target}`, { user, stillExists });
      }
    }

    return user;
  }

  async deleteFingerprintTemplate(
    target,
    fingerIndex,
    {
      user = null,
      templatesToRestore = [],
      fallback = "rewrite",
      strategy = "auto",
      verifyUserDelete = false,
    } = {}
  ) {
    const userRecord = user || (typeof target === "object" ? target : await this.findUser(target));
    let uid = parseInteger(userRecord.uid, "uid", { max: 0xffff });
    const userId = userRecord.userId ?? target ?? uid;

    if (strategy !== "rewrite") {
      try {
        const response = await this.command(
          COMMANDS.CMD_DEL_FPTMP,
          buildDeleteFingerprint(userId, fingerIndex)
        );
        assertAck(response, "delete fingerprint template", COMMANDS.CMD_ACK_OK);
        await this.refreshData();
        return { strategy: "direct", user: userRecord, restored: 0, restoreResult: null };
      } catch (error) {
        const unsupportedSingleDelete =
          error instanceof ZkCommandError &&
          error.details &&
          error.details.command === 4991;

        if (fallback !== "rewrite" || !unsupportedSingleDelete) {
          throw error;
        }
      }
    }

    try {
      const resolvedUser = await this.findUser(userId);
      uid = parseInteger(resolvedUser.uid, "uid", { max: 0xffff });
    } catch (resolveError) {
      throw new ZkCommandError(
        `delete user for fingerprint rewrite failed because device UID could not be resolved`,
        {
          userId: String(userId),
          suppliedUid: uid,
          cause: resolveError.message || String(resolveError),
        }
      );
    }

    const deleteUserResponse = await this.command(COMMANDS.CMD_DELETE_USER, userSnPayload(uid));
    assertAck(deleteUserResponse, "delete user for fingerprint rewrite", COMMANDS.CMD_ACK_OK);
    await this.refreshData();

    if (verifyUserDelete) {
      const users = await this.downloadUsers();
      const stillExists = users.find(
        (item) => item.uid === uid || String(item.userId) === String(userId)
      );
      if (stillExists) {
        throw new ZkCommandError(`delete user verification failed for ${userId}`, { user: userRecord, stillExists });
      }
    }

    await new Promise((resolve) => setTimeout(resolve, 1500));

    const baseUser = {
      uid,
      userId,
      name: userRecord.name || "",
      password: userRecord.password || "",
      privilege: userRecord.privilege ?? userRecord.role ?? 0,
      cardNo: userRecord.cardNo ?? userRecord.cardno ?? "",
      enabled: userRecord.enabled ?? 1,
      group: userRecord.group ?? 1,
    };

    await this.uploadUser(baseUser);

    const restoreResult = {
      success: 0,
      failed: 0,
      errors: [],
    };

    for (const template of templatesToRestore) {
      const templateFingerIndex = template.fingerIndex ?? template.fingerIdx;
      if (Number(templateFingerIndex) === Number(fingerIndex)) continue;

      try {
        await this.uploadUser({
          ...baseUser,
          fingerIndex: templateFingerIndex,
          valid: template.valid ?? template.flag ?? 1,
          template: template.template,
          templateBase64: template.templateBase64 ?? template.template,
          templateHex: template.templateHex,
        });
        restoreResult.success++;
      } catch (restoreError) {
        restoreResult.failed++;
        restoreResult.errors.push({
          fingerIndex: templateFingerIndex,
          error: restoreError.message || String(restoreError),
        });
      }
    }

    return {
      strategy: "rewrite",
      user: userRecord,
      restored: restoreResult.success,
      restoreResult,
    };
  }

  async refreshData() {
    const response = await this.command(COMMANDS.CMD_REFRESHDATA);
    assertAck(response, "refresh data", COMMANDS.CMD_ACK_OK);
  }

  /** Clear attendance transactions without removing users or biometric templates. */
  async clearAttendance() {
    await this.#disableDevice();
    try {
      const response = await this.command(COMMANDS.CMD_CLEAR_ATTLOG);
      assertAck(response, "clear attendance", COMMANDS.CMD_ACK_OK);
      await this.refreshData();
    } finally {
      // A failed clear/refresh must not leave the physical terminal disabled.
      await this.#enableDevice();
    }
  }

  async #readDataChunk(offset, length) {
    const payload = Buffer.alloc(8);
    payload.writeUInt32LE(offset, 0);
    payload.writeUInt32LE(length, 4);
    await (this.secure ? this.#sendSecure(COMMANDS.CMD_DATA_RDY, payload) : this.#sendPlain(COMMANDS.CMD_DATA_RDY, payload));
    const start = this.secure ? await this.#readSecure() : await this.#readPlain();
    // Small chunks come back inline as a single CMD_DATA frame, with no
    // CMD_PREPARE_DATA announcement and no trailing ACK.
    if (start.parsed.command === COMMANDS.CMD_DATA) {
      if (start.parsed.payload.length !== length) {
        throw new ZkProtocolError(`data chunk length mismatch: requested ${length}, received ${start.parsed.payload.length}`, { offset });
      }
      return start.parsed.payload;
    }
    if (start.parsed.command !== COMMANDS.CMD_PREPARE_DATA) {
      throw new ZkProtocolError(`expected CMD_PREPARE_DATA, got ${start.parsed.command}`);
    }
    const data = this.secure ? await this.#readSecure() : await this.#readPlain();
    if (data.parsed.command !== COMMANDS.CMD_DATA) {
      throw new ZkProtocolError(`expected CMD_DATA, got ${data.parsed.command}`, {
        offset,
        requestedLength: length,
        preparePayloadLength: start.parsed.payload.length,
        responsePayloadLength: data.parsed.payload.length,
        reply: data.parsed.reply,
        secure: this.secure,
      });
    }
    const ack = this.secure ? await this.#readSecure() : await this.#readPlain();
    assertAck(ack, "data chunk ACK", COMMANDS.CMD_ACK_OK);
    if (data.parsed.payload.length !== length) {
      throw new ZkProtocolError(`data chunk length mismatch: requested ${length}, received ${data.parsed.payload.length}`, { offset });
    }
    return data.parsed.payload;
  }

  async *#iterFixedTableRows(tableName, recordSize, parseRecord, parserOptions, downloadOptions) {
    let carry = Buffer.alloc(0);
    let headerRead = false;
    let expectedPayloadLength = 0;
    let index = 0;

    for await (const { chunk, totalBytes } of this.iterTableChunks(tableName, downloadOptions)) {
      let buffer = carry.length ? Buffer.concat([carry, chunk]) : chunk;
      carry = Buffer.alloc(0);

      if (!headerRead) {
        if (buffer.length < 4) {
          carry = Buffer.from(buffer);
          continue;
        }
        expectedPayloadLength = buffer.readUInt32LE(0);
        if (expectedPayloadLength !== totalBytes - 4) {
          throw new ZkProtocolError(
            `unexpected ${tableName} table length: header=${expectedPayloadLength}, filePayload=${totalBytes - 4}`
          );
        }
        if (expectedPayloadLength % recordSize !== 0) {
          throw new ZkProtocolError(`unexpected ${tableName} table payload length: ${expectedPayloadLength}`);
        }
        buffer = buffer.subarray(4);
        headerRead = true;
      }

      while (buffer.length >= recordSize) {
        yield parseRecord(buffer.subarray(0, recordSize), index, parserOptions);
        index += 1;
        buffer = buffer.subarray(recordSize);
      }
      if (buffer.length) carry = Buffer.from(buffer);
    }

    if (!headerRead && carry.length) throw new ZkProtocolError(`short ${tableName} table header`);
    if (carry.length) throw new ZkProtocolError(`truncated ${tableName} table record`);
    if (headerRead && index * recordSize !== expectedPayloadLength) {
      throw new ZkProtocolError(`truncated ${tableName} table payload`);
    }
  }

  async *#iterFingerprintRows(userIdByUid, parserOptions, downloadOptions) {
    let carry = Buffer.alloc(0);
    let headerRead = false;
    let expectedPayloadLength = 0;
    let bytesParsed = 0;
    let index = 0;

    for await (const { chunk, totalBytes } of this.iterTableChunks("fingerprints", downloadOptions)) {
      let buffer = carry.length ? Buffer.concat([carry, chunk]) : chunk;
      carry = Buffer.alloc(0);

      if (!headerRead) {
        if (buffer.length < 4) {
          carry = Buffer.from(buffer);
          continue;
        }
        expectedPayloadLength = buffer.readUInt32LE(0);
        if (expectedPayloadLength !== totalBytes - 4) {
          throw new ZkProtocolError(
            `unexpected fingerprints table length: header=${expectedPayloadLength}, filePayload=${totalBytes - 4}`
          );
        }
        buffer = buffer.subarray(4);
        headerRead = true;
      }

      while (buffer.length >= 2) {
        const recordLength = buffer.readUInt16LE(0);
        if (recordLength < 6) {
          throw new ZkProtocolError(`invalid fingerprint record length ${recordLength} at ${4 + bytesParsed}`);
        }
        if (buffer.length < recordLength) break;
        if (bytesParsed + recordLength > expectedPayloadLength) {
          throw new ZkProtocolError(`fingerprint record exceeds table payload at ${4 + bytesParsed}`);
        }
        yield parseFingerprintRecord(
          buffer.subarray(0, recordLength),
          index,
          4 + bytesParsed,
          userIdByUid,
          parserOptions
        );
        index += 1;
        bytesParsed += recordLength;
        buffer = buffer.subarray(recordLength);
      }
      if (buffer.length) carry = Buffer.from(buffer);
    }

    if (!headerRead && carry.length) throw new ZkProtocolError("short fingerprints table header");
    if (carry.length) throw new ZkProtocolError(`truncated fingerprint record at ${4 + bytesParsed}`);
    if (headerRead && bytesParsed !== expectedPayloadLength) {
      throw new ZkProtocolError("truncated fingerprints table payload");
    }
  }

  async #disableDevice() {
    const response = await this.command(COMMANDS.CMD_DISABLEDEVICE);
    assertAck(response, "disable device", COMMANDS.CMD_ACK_OK);
  }

  async #enableDevice() {
    const response = await this.command(COMMANDS.CMD_ENABLEDEVICE);
    assertAck(response, "enable device", COMMANDS.CMD_ACK_OK);
  }

  #log(event, details) {
    if (typeof this.logger === "function") this.logger(event, details);
  }
}

module.exports = {
  ZktecoClient,
  parseStatus,
};

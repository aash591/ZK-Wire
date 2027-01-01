"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { Duplex } = require("node:stream");
const { FrameTransport } = require("../src/transport");
const { ZktecoClient } = require("../src/client");
const { buildPlainFrame, parseFrame } = require("../src/framing");
const { COMMANDS: C } = require("../src/constants");

function socketFor(handler = () => {}) {
  return new Duplex({
    read() {},
    write(frame, _encoding, done) {
      try { handler(parseFrame(frame), this); done(); } catch (error) { done(error); }
    },
  });
}

function reply(socket, request, command = C.CMD_ACK_OK, payload = Buffer.alloc(0)) {
  socket.push(buildPlainFrame({ command, payload, session: 1, reply: request.reply }));
}

test("transport handles split headers and coalesced frames", async () => {
  const socket = socketFor();
  const transport = new FrameTransport(socket);
  const frame = buildPlainFrame({ command: C.CMD_ACK_OK });
  const first = transport.readFrame();
  socket.push(frame.subarray(0, 3));
  socket.push(Buffer.concat([frame.subarray(3), frame]));
  assert.deepEqual(await first, frame);
  assert.deepEqual(await transport.readFrame(), frame);
  transport.destroy();
});

test("timeout invalidates the connection and rejects all pending reads", async () => {
  const socket = socketFor();
  const transport = new FrameTransport(socket, { timeoutMs: 20 });
  await Promise.all([
    assert.rejects(transport.readFrame(), /read timeout/),
    assert.rejects(transport.readFrame({ timeoutMs: 1000 }), /read timeout/),
  ]);
  assert.equal(socket.destroyed, true);
  await assert.rejects(transport.readFrame(), /closed/);
});

test("malformed wrapper rejects all readers and closes the stream", async () => {
  const socket = socketFor();
  const transport = new FrameTransport(socket);
  const failures = [assert.rejects(transport.readFrame(), /bad frame/), assert.rejects(transport.readFrame(), /bad frame/)];
  socket.push(Buffer.alloc(8));
  await Promise.all(failures);
  assert.equal(socket.destroyed, true);
});

test("inline downloads respect maxBytes", async () => {
  const socket = socketFor((request, stream) => reply(stream, request,
    request.command === C.CMD_DATA_WRRQ ? C.CMD_DATA : C.CMD_ACK_OK,
    request.command === C.CMD_DATA_WRRQ ? Buffer.alloc(8) : Buffer.alloc(0)));
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  await assert.rejects(client.downloadTable("users", { maxBytes: 4 }), /table too large/);
  await client.close({ protocolExit: false });
  assert.equal(socket.destroyed, true);
});

test("short chunks fail instead of padding the download, and free the transfer", async () => {
  let freed = false;
  const socket = socketFor((request, stream) => {
    if (request.command === C.CMD_DATA_WRRQ) {
      const info = Buffer.alloc(13);
      info.writeUInt32LE(8, 1);
      reply(stream, request, C.CMD_ACK_OK, info);
    } else if (request.command === C.CMD_DATA_RDY) {
      reply(stream, request, C.CMD_PREPARE_DATA, Buffer.alloc(4));
      reply(stream, request, C.CMD_DATA, Buffer.alloc(4));
      reply(stream, request);
    } else {
      if (request.command === C.CMD_FREE_DATA) freed = true;
      reply(stream, request);
    }
  });
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  await assert.rejects(client.downloadTable("users"), /length mismatch/);
  assert.equal(freed, true);
  await client.close({ protocolExit: false });
});

test("a chunk answered inline with CMD_DATA is accepted without a prepare frame", async () => {
  const commands = [];
  const socket = socketFor((request, stream) => {
    commands.push(request.command);
    if (request.command === C.CMD_DATA_WRRQ) {
      const info = Buffer.alloc(13);
      info.writeUInt32LE(8, 1);
      reply(stream, request, C.CMD_ACK_OK, info);
    } else if (request.command === C.CMD_DATA_RDY) {
      reply(stream, request, C.CMD_DATA, Buffer.from("abcdefgh"));
    } else {
      reply(stream, request);
    }
  });
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  assert.equal((await client.downloadTable("fingerprints")).toString(), "abcdefgh");
  // No stray ACK was left behind to be mistaken for the next command's reply.
  assert.equal((await client.command(C.CMD_GET_VERSION)).parsed.command, C.CMD_ACK_OK);
  assert.deepEqual(commands.slice(1), [C.CMD_DATA_WRRQ, C.CMD_DATA_RDY, C.CMD_FREE_DATA, C.CMD_GET_VERSION]);
  await client.close({ protocolExit: false });
});

test("concurrent commands cannot interleave a user/template upload", async () => {
  const commands = [];
  const socket = socketFor((request, stream) => {
    commands.push(request.command);
    reply(stream, request);
  });
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  await Promise.all([
    client.uploadUser({ uid: 1, userId: "employee", fingerIndex: 0, template: Buffer.alloc(10) }),
    client.command(C.CMD_GET_VERSION),
  ]);
  assert.deepEqual(commands, [C.CMD_CONNECT, C.CMD_USER_WRQ, C.CMD_USERGRP_WRQ, C.CMD_VERIFY_WRQ,
    C.CMD_PREPARE_DATA, C.CMD_DATA, C.CMD_CHECKSUM_BUFFER, C.CMD_TMP_WRITE,
    C.CMD_FREE_DATA, C.CMD_REFRESHDATA, C.CMD_GET_VERSION]);
  await client.close({ protocolExit: false });
});

test("clear attendance disables, clears, refreshes, and re-enables the device", async () => {
  const commands = [];
  const socket = socketFor((request, stream) => {
    commands.push(request.command);
    reply(stream, request);
  });
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  await client.clearAttendance();
  assert.deepEqual(commands, [C.CMD_CONNECT, C.CMD_DISABLEDEVICE, C.CMD_CLEAR_ATTLOG,
    C.CMD_REFRESHDATA, C.CMD_ENABLEDEVICE]);
  await client.close({ protocolExit: false });
});

test("clear attendance re-enables the device when clearing fails", async () => {
  const commands = [];
  const socket = socketFor((request, stream) => {
    commands.push(request.command);
    reply(stream, request, request.command === C.CMD_CLEAR_ATTLOG ? C.CMD_ACK_ERROR : C.CMD_ACK_OK);
  });
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  await assert.rejects(client.clearAttendance(), /clear attendance/);
  assert.deepEqual(commands, [C.CMD_CONNECT, C.CMD_DISABLEDEVICE, C.CMD_CLEAR_ATTLOG, C.CMD_ENABLEDEVICE]);
  await client.close({ protocolExit: false });
});

test("attendance download returns no records when command 4989 follows a cleared log", async () => {
  const commands = [];
  const socket = socketFor((request, stream) => {
    commands.push(request.command);
    if (request.command === C.CMD_DATA_WRRQ) reply(stream, request, 4989);
    else if (request.command === C.CMD_GET_FREE_SIZES) reply(stream, request, C.CMD_ACK_OK, Buffer.alloc(80));
    else reply(stream, request);
  });
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  assert.deepEqual(await client.downloadAttendance(), []);
  const streamed = [];
  for await (const row of client.iterAttendance()) streamed.push(row);
  assert.deepEqual(streamed, []);
  assert.deepEqual(commands.slice(1), [C.CMD_DATA_WRRQ, C.CMD_DISABLEDEVICE, C.CMD_GET_FREE_SIZES,
    C.CMD_ENABLEDEVICE, C.CMD_DATA_WRRQ, C.CMD_DISABLEDEVICE, C.CMD_GET_FREE_SIZES, C.CMD_ENABLEDEVICE]);
  await client.close({ protocolExit: false });
});

test("attendance download keeps command 4989 as an error when logs remain", async () => {
  const socket = socketFor((request, stream) => {
    if (request.command === C.CMD_DATA_WRRQ) reply(stream, request, 4989);
    else if (request.command === C.CMD_GET_FREE_SIZES) {
      const status = Buffer.alloc(80);
      status.writeUInt32LE(1, 32);
      reply(stream, request, C.CMD_ACK_OK, status);
    } else reply(stream, request);
  });
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  await assert.rejects(client.downloadAttendance(), /command 4989/);
  await client.close({ protocolExit: false });
});

test("employee ID takes precedence over a colliding internal UID", async () => {
  const client = new ZktecoClient({ host: "test" });
  client.downloadUsers = async () => [{ uid: 7, userId: "other" }, { uid: 42, userId: "7" }];
  assert.equal((await client.findUser("7")).uid, 42);
});

test("failed fingerprint upload frees device buffer before queued commands", async () => {
  const commands = [];
  const socket = socketFor((request, stream) => {
    commands.push(request.command);
    reply(stream, request, request.command === C.CMD_TMP_WRITE ? C.CMD_ACK_ERROR : C.CMD_ACK_OK);
  });
  const client = await ZktecoClient.connect({ host: "test", socketFactory: async () => socket });
  await Promise.all([
    assert.rejects(client.uploadFingerprint({ uid: 1, fingerIndex: 0, template: Buffer.alloc(10) }), /commit template/),
    client.command(C.CMD_GET_VERSION),
  ]);
  assert.deepEqual(commands.slice(-3), [C.CMD_TMP_WRITE, C.CMD_FREE_DATA, C.CMD_GET_VERSION]);
  await client.close({ protocolExit: false });
});

test("invalid fingerprint metadata fails before sending any commands", async () => {
  const client = new ZktecoClient({ host: "test" });
  await assert.rejects(client.uploadFingerprint({ uid: 1, fingerIndex: 10, template: Buffer.alloc(10) }), /fingerIndex/);
  await assert.rejects(client.uploadFingerprint({ uid: 1, fingerIndex: 0, template: Buffer.alloc(0) }), /empty/);
});

test("authentication rejection is classified and closes the connection", async () => {
  const socket = socketFor((request, stream) => reply(stream, request, C.CMD_ACK_UNAUTH));
  await assert.rejects(ZktecoClient.connect({ host: "test", socketFactory: async () => socket }),
    { name: "ZkAuthenticationError" });
  assert.equal(socket.destroyed, true);
});

test("close bounds protocol exit and destroys a device that stops replying", async () => {
  const socket = socketFor();
  const client = new ZktecoClient({ host: "test", timeoutMs: 10000 });
  client.socket = socket;
  client.transport = new FrameTransport(socket, { timeoutMs: 10000 });
  const started = Date.now();
  await client.close({ timeoutMs: 20 });
  assert.equal(socket.destroyed, true);
  assert.ok(Date.now() - started < 1000);
  assert.equal(client.transport.waiters.length, 0);
});

test("forced close rejects a pending operation without sending protocol exit", async () => {
  let writes = 0;
  const socket = socketFor(() => { writes++; });
  const client = new ZktecoClient({ host: "test" });
  client.socket = socket;
  client.transport = new FrameTransport(socket);
  const pending = assert.rejects(client.transport.readFrame(), /closed/);
  await client.close({ protocolExit: false });
  await pending;
  assert.equal(writes, 0);
  assert.equal(socket.destroyed, true);
});

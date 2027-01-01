"use strict";

const net = require("net");
const { ZkProtocolError, ZkTimeoutError } = require("./errors");

function connectTcp({ host, port = 4370, timeoutMs = 8000 }) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new ZkTimeoutError(`connect timeout after ${timeoutMs}ms`, { host, port }));
    }, timeoutMs);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.setNoDelay(true);
      resolve(socket);
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

class FrameTransport {
  constructor(socket, { timeoutMs = 8000, maxFrameBytes = 16 * 1024 * 1024 } = {}) {
    this.socket = socket;
    this.timeoutMs = timeoutMs;
    this.maxFrameBytes = maxFrameBytes;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
    this.closed = false;

    socket.on("data", (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.#pump();
    });
    socket.on("error", (error) => this.#fail(error));
    socket.on("close", () => {
      this.closed = true;
      this.#rejectAll(new ZkProtocolError("socket closed"));
    });
  }

  async write(frame) {
    if (this.closed) throw new ZkProtocolError("socket is closed");
    return new Promise((resolve, reject) => {
      this.socket.write(frame, (error) => (error ? reject(error) : resolve()));
    });
  }

  readFrame({ timeoutMs = this.timeoutMs } = {}) {
    if (this.closed) return Promise.reject(new ZkProtocolError("socket is closed"));
    return new Promise((resolve, reject) => {
      const waiter = {
        settled: false,
        resolve: null,
        reject: null,
      };
      const removeWaiter = () => {
        const index = this.waiters.indexOf(waiter);
        if (index !== -1) this.waiters.splice(index, 1);
      };
      const timer = setTimeout(() => {
        if (waiter.settled) return;
        waiter.settled = true;
        removeWaiter();
        const error = new ZkTimeoutError(`read timeout after ${timeoutMs}ms`);
        reject(error);
        // A late reply cannot safely be assigned to a subsequent command.
        this.#fail(error);
      }, timeoutMs);
      waiter.resolve = (frame) => {
        if (waiter.settled) return;
        waiter.settled = true;
        clearTimeout(timer);
        resolve(frame);
      };
      waiter.reject = (error) => {
        if (waiter.settled) return;
        waiter.settled = true;
        clearTimeout(timer);
        reject(error);
      };
      this.waiters.push(waiter);
      this.#pump();
    });
  }

  close() {
    this.destroy();
  }

  destroy() {
    this.#fail(new ZkProtocolError("socket is closed"));
  }

  #fail(error) {
    this.closed = true;
    this.buffer = Buffer.alloc(0);
    this.#rejectAll(error);
    this.socket.destroy();
  }

  #rejectAll(error) {
    while (this.waiters.length) this.waiters.shift().reject(error);
  }

  #pump() {
    while (this.waiters.length) {
      if (this.buffer.length < 8) return;
      if (this.buffer[0] !== 0x50 || this.buffer[1] !== 0x50 ||
          !((this.buffer[2] === 0x82 && this.buffer[3] === 0x7d) ||
            (this.buffer[2] === 0x83 && this.buffer[3] === 0x7c))) {
        const prefix = this.buffer.subarray(0, Math.min(this.buffer.length, 16)).toString("hex");
        this.#fail(new ZkProtocolError(`bad frame prefix ${prefix}`));
        return;
      }
      const length = this.buffer.readUInt32LE(4);
      if (length < 8 || length > this.maxFrameBytes) {
        this.#fail(new ZkProtocolError(`invalid frame length: ${length}`));
        return;
      }
      if (this.buffer.length < 8 + length) return;
      const frame = this.buffer.subarray(0, 8 + length);
      this.buffer = this.buffer.subarray(8 + length);
      this.waiters.shift().resolve(frame);
    }
  }
}

module.exports = {
  FrameTransport,
  connectTcp,
};

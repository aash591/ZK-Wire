"use strict";

class ZkError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = new.target.name;
    this.details = details;
  }
}

class ZkProtocolError extends ZkError {}
class ZkTimeoutError extends ZkError {}
class ZkAuthenticationError extends ZkError {}
class ZkCommandError extends ZkError {}
class ZkValidationError extends ZkError {}

function assertAck(response, label, okCommand) {
  if (response.parsed.command !== okCommand) {
    throw new ZkCommandError(`${label} failed with command ${response.parsed.command}`, {
      command: response.parsed.command,
      session: response.parsed.session,
      reply: response.parsed.reply,
    });
  }
}

module.exports = {
  ZkAuthenticationError,
  ZkCommandError,
  ZkError,
  ZkProtocolError,
  ZkTimeoutError,
  ZkValidationError,
  assertAck,
};

"use strict";

const { COMMANDS, COMMAND_NAMES, REALTIME_EVENTS, TABLES, commandName } = require("./constants");
const { ZktecoClient, parseStatus } = require("./client");
const errors = require("./errors");
const framing = require("./framing");
const payloads = require("./payloads");
const tables = require("./tables");
const time = require("./time");

module.exports = {
  COMMANDS,
  COMMAND_NAMES,
  REALTIME_EVENTS,
  TABLES,
  ZktecoClient,
  commandName,
  connect: ZktecoClient.connect,
  parseStatus,
  ...errors,
  framing,
  payloads,
  tables,
  time,
};

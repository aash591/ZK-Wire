"use strict";

const COMMANDS = Object.freeze({
  CMD_CONNECT: 1000,
  CMD_EXIT: 1001,
  CMD_ENABLEDEVICE: 1002,
  CMD_DISABLEDEVICE: 1003,
  CMD_AUTH: 1102,
  CMD_ACK_OK: 2000,
  CMD_ACK_ERROR: 2001,
  CMD_ACK_UNAUTH: 2005,

  CMD_OPTIONS_RRQ: 11,
  CMD_OPTIONS_WRQ: 12,
  CMD_CLEAR_ATTLOG: 15,
  CMD_USER_WRQ: 8,
  CMD_DELETE_USER: 18,
  CMD_DELETE_USERTEMP: 19,
  CMD_USERGRP_RRQ: 21,
  CMD_USERGRP_WRQ: 22,
  CMD_USERTZ_RRQ: 23,
  CMD_USERTZ_WRQ: 24,
  CMD_GRPTZ_RRQ: 25,
  CMD_GRPTZ_WRQ: 26,
  CMD_TZ_RRQ: 27,
  CMD_TZ_WRQ: 28,
  CMD_ULG_RRQ: 29,
  CMD_ULG_WRQ: 30,
  CMD_UNLOCK: 31,
  CMD_GET_FREE_SIZES: 50,
  CMD_STATE_RRQ: 64,
  CMD_DOORSTATE_RRQ: 75,
  CMD_VERIFY_WRQ: 79,
  CMD_TMP_WRITE: 87,
  CMD_CHECKSUM_BUFFER: 119,
  CMD_DEL_FPTMP: 134,
  CMD_GET_TIME: 201,
  CMD_SET_TIME: 202,
  CMD_REG_EVENT: 500,
  CMD_REFRESHDATA: 1013,
  CMD_REFRESHOPTION: 1014,
  CMD_GET_VERSION: 1100,
  CMD_PREPARE_DATA: 1500,
  CMD_DATA: 1501,
  CMD_FREE_DATA: 1502,
  CMD_DATA_WRRQ: 1503,
  CMD_DATA_RDY: 1504,
  CMD_NEWPROTO_REQUIRED: 6001,
  CMD_KEY_EXCHANGE_INIT: 10063,
  CMD_KEY_EXCHANGE_VERIFY: 10064,
  CMD_KEY_EXCHANGE_COMPLETE: 10065,
  CMD_NEWPROTO_SECURE_CHALLENGE: 1106,
});

const COMMAND_NAMES = Object.freeze(
  Object.fromEntries(Object.entries(COMMANDS).map(([name, value]) => [value, name]))
);

const TABLES = Object.freeze({
  users: { table: 0x09, subtype: 0x05, name: "users" },
  fingerprints: { table: 0x07, subtype: 0x02, name: "fingerprints" },
  attendance: { table: 0x0d, subtype: 0x00, name: "attendance" },
});

const REALTIME_EVENTS = Object.freeze({
  1: "EF_ATTLOG",
  2: "EF_FINGER",
  4: "EF_ENROLLUSER",
  8: "EF_ENROLLFINGER",
  16: "EF_BUTTON",
  32: "EF_UNLOCK",
  128: "EF_VERIFY",
  256: "EF_FPFTR",
  512: "EF_ALARM",
});

function commandName(command) {
  return COMMAND_NAMES[command] ? `${COMMAND_NAMES[command]}/${command}` : String(command);
}

module.exports = {
  COMMANDS,
  COMMAND_NAMES,
  REALTIME_EVENTS,
  TABLES,
  commandName,
};

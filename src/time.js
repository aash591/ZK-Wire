"use strict";

function packZkTime(date = new Date()) {
  const value = date instanceof Date ? date : new Date(date);
  if (Number.isNaN(value.getTime())) throw new Error(`invalid date: ${date}`);
  const year = value.getFullYear();
  if (year < 2000 || year > 2099) {
    throw new Error(`ZK packed time supports years 2000-2099, got ${year}`);
  }
  return (
    (year - 2000) * 12 * 31 * 24 * 60 * 60 +
    value.getMonth() * 31 * 24 * 60 * 60 +
    (value.getDate() - 1) * 24 * 60 * 60 +
    value.getHours() * 60 * 60 +
    value.getMinutes() * 60 +
    value.getSeconds()
  ) >>> 0;
}

function unpackZkTime(packed) {
  const value = Number(packed) >>> 0;
  const second = value % 60;
  const minute = Math.floor(value / 60) % 60;
  const hour = Math.floor(value / 3600) % 24;
  const day = Math.floor(value / (3600 * 24)) % 31 + 1;
  const month = Math.floor(value / (3600 * 24 * 31)) % 12;
  const year = Math.floor(value / (3600 * 24 * 31 * 12)) + 2000;
  return new Date(year, month, day, hour, minute, second);
}

module.exports = {
  packZkTime,
  unpackZkTime,
};

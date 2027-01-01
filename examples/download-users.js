"use strict";

const { ZktecoClient } = require("../src");

async function main() {
  if (!process.env.ZK_HOST || process.env.ZK_PASSWORD === undefined) {
    throw new Error("Set ZK_HOST and ZK_PASSWORD to the authorized terminal's configured values (0 only if no key is configured).");
  }
  const client = await ZktecoClient.connect({ host: process.env.ZK_HOST, port: Number(process.env.ZK_PORT || 4370), password: process.env.ZK_PASSWORD, timeoutMs: 10000 });
  try {
    let count = 0;
    for await (const row of client.iterUsers({ includeRaw: false })) count++;
    console.log("Users:", count);
  } finally { await client.close(); }
}
main().catch((error) => { console.error(error.message); process.exitCode = 1; });

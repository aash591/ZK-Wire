# ZK-Wire

[![Tests](https://github.com/aash591/ZK-Wire/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/aash591/ZK-Wire/actions/workflows/test.yml)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Native Node.js library for ZKTeco and eSSL biometric attendance devices, supporting encrypted TCP communication, user management, fingerprints and attendance logs without vendor SDKs or DLLs.**

ZK-Wire connects directly to compatible terminals over a local network. It provides a JavaScript API for attendance records, device users, fingerprint templates, and device administration without relying on the Windows COM SDK, vendor DLLs, or a separate middleware service.

The client uses only built-in Node.js modules. It is designed for integration into HRMS, payroll, and attendance applications running on Windows, Linux, or containers.

> **Development preview — v0.1.0.** The source is available for review on GitHub. ZK-Wire is available under the MIT License and is not yet published to npm. Firmware compatibility is limited to verified devices; this is not an official vendor SDK.

> ⭐ **Found ZK-Wire useful?** [Star the repository](https://github.com/aash591/ZK-Wire) to help other developers discover it. Share a compatibility report, report a bug, or [contribute an improvement](CONTRIBUTING.md).

## Features

- Direct TCP connections to standalone terminals (default port `4370`).
- Legacy protocol and newer RSA/AES encrypted transport.
- User, attendance, and fingerprint table downloads.
- Async iterators for processing large tables without buffering all records in memory.
- Bounded chunked transfers, frame validation, and connection timeouts.
- Optional device public-key fingerprint pinning for encrypted sessions.
- Administrative API for user maintenance, device clock settings, and attendance-log maintenance.
- Zero third-party runtime dependencies.

## Compatibility

| Environment or device | Status |
| --- | --- |
| Node.js 18+ | Declared minimum; Node 22 and 24 exercised in CI |
| Windows and Ubuntu | Automated communication tests pass on both |
| eSSL X2008, firmware `Ver 6.60 Apr 18 2025` | Encrypted connection and user-table read verified with no configured Comm Key |
| Legacy standalone protocol | Implemented; compatibility depends on firmware and record layouts |
| Encrypted firmware with a nonzero Comm Key | Not yet verified; unsupported for this preview |

Other firmware and device models may behave differently. Docker and Linux deployments do not require vendor binaries, but the network must allow the configured terminal service. Live event subscriptions and ADMS/PUSH are not currently implemented.

## Installation

Install the development preview directly from GitHub:

```bash
npm install github:aash591/ZK-Wire
```

Or clone the source for local development:

```bash
git clone https://github.com/aash591/ZK-Wire.git
cd ZK-Wire
npm test
```

To consume the local package from a Node.js application:

```bash
npm install /path/to/ZK-Wire
```

The package name is `zk-wire`. Public npm installation will be available only after an npm release is published.

## Quick start

Set `ZK_HOST` to the address of an attendance terminal you administer, and `ZK_PASSWORD` to its configured Comm Key. Supply `0` only when no key is configured. Do not commit these values.

```js
const { ZktecoClient } = require('zk-wire');

async function main() {
  if (!process.env.ZK_HOST || process.env.ZK_PASSWORD === undefined) {
    throw new Error('Set ZK_HOST and ZK_PASSWORD first');
  }

  const client = await ZktecoClient.connect({
    host: process.env.ZK_HOST,
    port: Number(process.env.ZK_PORT || 4370),
    password: process.env.ZK_PASSWORD,
    timeoutMs: 10_000,
  });

  try {
    console.log('Firmware:', await client.firmwareVersion());
    console.log('Encrypted connection:', client.secure);

    let count = 0;
    for await (const user of client.iterUsers({ includeRaw: false })) {
      // Process authorized user metadata in your application.
      count++;
    }
    console.log('Users:', count);
  } finally {
    await client.close();
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
```

See [examples](examples/) for firmware and user-count scripts that do not print employee records. Run `npm run example:status` or `npm run example:users` after configuring the environment.

## Connection options

| Option | Default | Description |
| --- | --- | --- |
| `host` | Required | Authorized terminal hostname or IP address |
| `port` | `4370` | Terminal TCP service port |
| `password` | Empty | Configured communication key for legacy authentication |
| `timeoutMs` | `8000` | Connection and frame-read timeout in milliseconds |
| `maxFrameBytes` | `16777216` | Maximum accepted frame size in bytes |
| `expectedDevicePublicKeyFingerprint` | `null` | Expected SHA-256 public-key fingerprint for encrypted devices |

`ZktecoClient.connect(options)` returns a connected client. Use `close()` in a `finally` block to release resources even if an operation fails.

## API overview

| Operation | Methods |
| --- | --- |
| Connection | `ZktecoClient.connect()`, `close()` |
| Device information | `firmwareVersion()`, `getTime()`, `status()` |
| Users | `iterUsers()`, `downloadUsers()`, `findUser()` |
| Attendance | `iterAttendance()`, `downloadAttendance()` |
| Fingerprints | `iterFingerprints()`, `downloadFingerprints()` |
| Raw tables | `iterTableChunks()`, `downloadTable()` |
| Administration | `uploadUser()`, `uploadFingerprint()`, `deleteUser()`, `setTime()`, `refreshData()`, `clearAttendance()` |

`status()` temporarily disables and re-enables terminal input for protocol compatibility. Do not use it as a high-frequency health poll while people are punching.

Administrative methods may change stored records, enrollment, or device time. Call them only with the required permission and operational safeguards. Never retry a failed write blindly when the outcome is unknown.

### Streaming attendance records

Inside an established client session, process one row at a time:

```js
for await (const record of client.iterAttendance({ includeRaw: false })) {
  // Persist record.userId, record.timestamp, and record.status
  // in the authorized application's protected datastore.
}
```

Attendance timestamps are decoded as device-local wall-clock values using the Node process timezone. Configure the runtime to match the terminal timezone before storing or converting timestamps. The device does not provide a timezone offset in the packed value.

For smaller tables, the corresponding `downloadAttendance()`, `downloadUsers()`, and `downloadFingerprints()` helpers return arrays. Prefer iterators when processing large tables.

### Transfer limits and progress

```js
await client.downloadTable('attendance', {
  collect: false,
  maxBytes: 64 * 1024 * 1024,
  onChunk: ({ offset, totalBytes }) => {
    console.log(`${offset}/${totalBytes}`);
  },
});
```

Raw table downloads support `collect: false` to avoid retaining the complete binary transfer. Parsed row APIs support `includeRaw: false` (the default for users and attendance). Fingerprint downloads include biometric template buffers by default; use `includeTemplate: false` when template metadata is sufficient.

## Security considerations

- Use ZK-Wire only with devices you own or are authorized to administer. It does not provide password recovery or unrestricted access to arbitrary terminals.
- Legacy sessions are plaintext. Use a trusted LAN or VPN, and do not expose the terminal port to the public internet.
- Newer supported sessions negotiate RSA/AES transport. This is not TLS; pin a device public-key fingerprint obtained through a trusted process if you need peer verification.
- The encrypted connection path has only been verified with a zero/unconfigured Comm Key. Do not assume that encrypted firmware requiring separate configured-key authentication is supported.
- Treat user records, card identifiers, attendance logs, and fingerprint templates as sensitive personal data. Avoid logs, screenshots, and exports containing real employee data.
- A connection timeout invalidates the current session. Reconnect before retrying; recover uncertain write operations by checking the resulting device state.

## Development and testing

```bash
npm test              # simulated terminal and transport regression tests
npm run check         # verify the package loads
npm run pack:check    # preview the contents of the npm package
```

GitHub Actions runs the synthetic test suite and package checks on Windows and Ubuntu with Node.js 22 and 24. Tests use simulated sockets and do not require a connected biometric terminal.

### Reporting compatibility issues

Open a [GitHub issue](https://github.com/aash591/ZK-Wire/issues) with the device model, firmware version, runtime, operation, and sanitized error message. Do not post communication keys, private addresses, biometric data, raw captures, or vendor binaries.

## Roadmap

- Additional firmware and encrypted Comm Key compatibility verification.
- Expanded simulated and opt-in device integration tests.
- TypeScript declarations.
- Real-time attendance events.
- npm registry publication.

## License and attribution

ZK-Wire is released under the [MIT License](LICENSE). Contributions, compatibility reports, and documentation improvements are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). ZK-Wire is an independent interoperability project maintained by [aash591](https://github.com/aash591); it is not affiliated with or endorsed by ZKTeco or eSSL. Manufacturer names are used to identify compatible devices.

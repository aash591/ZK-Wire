# ZK-Wire

[![Tests](https://github.com/aash591/ZK-Wire/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/aash591/ZK-Wire/actions/workflows/test.yml) [![MIT License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**A native Node.js library for ZKTeco and eSSL biometric attendance devices, supporting both legacy and newer encrypted TCP protocols without vendor SDKs or DLLs.**

ZK-Wire brings RSA/AES encrypted transport, user management, fingerprint templates, and attendance downloads together in a dependency-free JavaScript client. It is built for HRMS, payroll, and attendance integrations on Linux, Windows, and Docker, with a direct connection to the terminal rather than a proprietary middleware service.

⭐ If ZK-Wire helps you, [star the repository](https://github.com/aash591/ZK-Wire). Device compatibility reports and [contributions](CONTRIBUTING.md) are welcome.

## Features

- **Modern and legacy devices:** native encrypted RSA/AES transport and legacy Comm Key authentication.
- **User management:** read, find, add, update, and delete users.
- **Attendance and fingerprints:** download attendance records, read or upload fingerprint templates, and stream large tables efficiently.
- **Device administration:** read firmware, status, and time; set the clock and maintain attendance logs.
- **Reliable transfers:** frame validation, size limits, connection timeouts, and optional device public-key pinning.
- **Zero runtime dependencies:** only built-in Node.js modules, no Windows COM SDK.

## Installation

```bash
npm install github:aash591/ZK-Wire
```

Or clone the repository for development. The npm registry release is planned; the current version is `0.1.0`.

## Quick start

Set `ZK_HOST` and `ZK_PASSWORD` in your environment to the address and configured communication key of your own authorized terminal. Use `0` only when no Comm Key is configured.

```js
const { ZktecoClient } = require('zk-wire');

async function main() {
  if (!process.env.ZK_HOST || process.env.ZK_PASSWORD === undefined) {
    throw new Error('Set ZK_HOST and ZK_PASSWORD first');
  }

  const client = await ZktecoClient.connect({
    host: process.env.ZK_HOST,
    port: 4370,
    password: process.env.ZK_PASSWORD,
    timeoutMs: 10_000,
  });

  try {
    console.log('Firmware:', await client.firmwareVersion());
    console.log('Encrypted:', client.secure);

    let count = 0;
    for await (const user of client.iterUsers()) {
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

Use `iterAttendance()` or `iterFingerprints({ includeTemplate: false })` to process records one at a time without retaining entire tables. The corresponding `download*()` helpers return arrays. Raw table transfers support a byte limit and progress callback:

```js
await client.downloadTable('attendance', {
  collect: false,
  maxBytes: 64 * 1024 * 1024,
  onChunk: ({ offset, totalBytes }) => console.log(`${offset}/${totalBytes}`),
});
```

## API

| Area | Methods |
| --- | --- |
| Connection | `ZktecoClient.connect(options)`, `close()` |
| Device info | `firmwareVersion()`, `getTime()`, `status()` |
| Users | `iterUsers()`, `downloadUsers()`, `findUser()`, `uploadUser()`, `deleteUser()` |
| Attendance | `iterAttendance()`, `downloadAttendance()`, `clearAttendance()` |
| Fingerprints | `iterFingerprints()`, `downloadFingerprints()`, `uploadFingerprint()` |
| Raw data | `iterTableChunks()`, `downloadTable()` |
| Administration | `setTime()`, `refreshData()` |

Connection options include `host`, `port` (default `4370`), `password`, `timeoutMs` (default `8000`), `maxFrameBytes`, and `expectedDevicePublicKeyFingerprint`.

## Compatibility

| Environment or device | Status |
| --- | --- |
| Node.js 18+ | Declared minimum; CI tests Node 22 and 24 on Windows and Ubuntu |
| Legacy standalone protocol | Implemented, including configured Comm Key authentication |
| Encrypted standalone protocol | Verified on X2008; see [tested devices](TESTED_DEVICES.md) |
| Encrypted devices with a nonzero Comm Key | Not yet verified on hardware |

ZK-Wire negotiates encrypted sessions independently of the legacy Comm Key authentication path; firmware that requires additional configured-key authentication has not yet been validated. Other device models may use different record layouts or protocol variants. **Tested a different device?** Help the community by adding your results to [TESTED_DEVICES.md](TESTED_DEVICES.md) via a pull request or opening a [compatibility report](https://github.com/aash591/ZK-Wire/issues/new). Live event subscriptions and ADMS/PUSH are not implemented.

**Tested on two physical terminals:** an X2008 and an iFace unit that reports X2008. All currently implemented functions passed in maintainer testing. See the [tested-device list](TESTED_DEVICES.md) for scope and firmware details.

## Important notes

- Use a trusted LAN or VPN and only devices you administer. Legacy traffic is plaintext; encrypted transport is not TLS. Use public-key fingerprint pinning when appropriate.
- `status()` briefly disables and re-enables terminal input for protocol compatibility. Administrative methods change device state and should be used with care.
- Protect employee records, Comm Keys, card identifiers, and biometric templates. Fingerprint downloads include templates by default; set `includeTemplate: false` for metadata only.
- Attendance times are decoded as device-local wall-clock values in the Node process timezone. Match that timezone to the terminal before storing timestamps.
- A read timeout invalidates the connection. Reconnect before retrying; check uncertain write outcomes rather than blindly repeating them.

## Development and contributions

```bash
git clone https://github.com/aash591/ZK-Wire.git
cd ZK-Wire
npm test
npm run check
npm run pack:check
```

The [examples](examples/) and automated tests make it easy to get started. The test suite uses simulated terminals and does not require actual biometric hardware. See [CONTRIBUTING.md](CONTRIBUTING.md) for reporting device compatibility, submitting patches, and testing changes.

## License

[MIT](LICENSE). ZK-Wire is an independent interoperability project maintained by [aash591](https://github.com/aash591), not affiliated with or endorsed by ZKTeco or eSSL.

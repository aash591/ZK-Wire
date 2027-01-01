# ZKWire

Unofficial native Node.js client for authorized ZKTeco/eSSL standalone attendance terminals. Uses built-in Node.js networking and cryptography; no Windows SDK, DLL, Wine, or external runtime dependencies. Intended for Windows, Linux, and containerized applications.

**Development preview (0.1.0):** source preview. The package has not been published to npm. An open-source license has not yet been selected.

## Install locally

```sh
npm install /path/to/zk-wire
```

After the package is published, installation will be `npm install zk-wire`.

## Quick start

Connect only to a terminal you administer and use its actual configured communication key. Supply the host and key via configuration, never commit credentials. A device without a configured key uses `0`.

```js
const { ZktecoClient } = require('zk-wire');

const client = await ZktecoClient.connect({
  host: process.env.ZK_HOST,
  port: Number(process.env.ZK_PORT || 4370),
  password: process.env.ZK_PASSWORD,
  timeoutMs: 10000,
});
try {
  console.log('Encrypted:', client.secure);
  console.log('Firmware:', await client.firmwareVersion());
  console.log('Time:', await client.getTime());
  let count = 0;
  for await (const user of client.iterUsers({ includeRaw: false })) {
    count++;
    // Handle authorized user metadata in your own protected application.
  }
  console.log('Users:', count);
} finally {
  await client.close();
}
```

## API

- `ZktecoClient.connect(options)`, `close()`: connection lifecycle.
- `firmwareVersion()`, `getTime()`, `status()`: device information. `status()` briefly disables and re-enables the terminal following the existing protocol compatibility behavior; avoid polling it while staff are punching.
- `iterUsers()`, `iterAttendance()`, `iterFingerprints()`: streamed records; corresponding `download*()` methods collect all rows.
- `downloadTable(table, { collect, maxBytes, onChunk })`, `iterTableChunks()`: bounded binary transfers.
- Administrative methods: `setTime()`, `uploadUser()`, `uploadFingerprint()`, `deleteUser()`, `clearAttendance()`, `refreshData()`. These change device state; call only with explicit authorization and never automatically retry uncertain write outcomes.

## Security and compatibility

- Older firmware can use plaintext transport and legacy Comm Key authentication. Use a trusted private network or VPN; never expose port 4370 directly to the internet.
- The secure transport uses RSA negotiation and AES wrapping. It is not TLS and does not establish a trusted identity by default. Where supported, obtain the device public-key fingerprint via a trusted initial connection and pin it with `expectedDevicePublicKeyFingerprint`.
- Encrypted connections with a nonzero Comm Key have not been validated for this release. Do not use this preview on a device that requires a nonzero key until configured-key authentication is supported and verified. The library's existing encrypted session negotiation is not a substitute for valid configured credentials.
- Never store or expose passwords, card identifiers, fingerprint templates, raw records or private network details in logs or public issues. For fingerprint metadata-only retrieval, pass `includeTemplate: false`.
- Read timeouts invalidate the connection. Use a new connection for retries. Limit download size and use streamed APIs for large datasets.

## Compatibility evidence

The native transport was successfully exercised on an authorized eSSL X2008 (firmware Ver 6.60 Apr 18 2025) with no configured Comm Key. The earlier HRSync implementation read all user records; other encrypted firmware and nonzero Comm Keys require separate validation. No claim of universal firmware support is made. Simulated tests cover protocol handling without contacting a terminal.

## Development

```sh
npm test
npm run check
npm pack --dry-run
```

Examples require explicit `ZK_HOST` and `ZK_PASSWORD` environment variables; they print only status or counts, not employee records. No example automatically performs a destructive operation.

## Project status

Independent interoperability project; not affiliated with, endorsed by, or supported by ZKTeco or eSSL. Device and manufacturer names are used only to identify compatibility. Do not submit private captures, vendor binaries, credentials, or personal data in issues.

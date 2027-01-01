# Tested Devices

ZK-Wire has been tested on two different physical attendance terminals during its development and integration with HRSync. Both identify themselves as `X2008` through the device interface, although one is an iFace model.

## Hardware compatibility

| Physical device | Reported model | Test coverage |
| --- | --- | --- |
| X2008 | `X2008` | All currently implemented functions passed (maintainer-tested) |
| iFace model | `X2008` | All currently implemented functions passed (maintainer-tested) |

The maintainer reports successful testing of the implemented connection, device information, user management, attendance, fingerprint, and administrative functions on both units. This includes the applicable read and write operations listed in the [API overview](README.md#api).

### Confirmed encrypted transport

A separate read-only verification on an X2008 terminal confirmed firmware `Ver 6.60 Apr 18 2025`, successful RSA/AES encrypted communication, and retrieval of the user table with no configured Comm Key. The specific firmware versions for both physical units and encrypted connections with nonzero Comm Keys have not yet been recorded or independently verified.

These results describe the tested units, not every device marketed under the X2008 or iFace name. Record layouts, firmware versions, and authentication requirements may vary. Face-template operations and real-time event subscriptions are not part of the current API.

## Add your device

If you have tested ZK-Wire on a different device, open an [issue](https://github.com/aash591/ZK-Wire/issues) or submit a pull request to this file with the physical model, reported model, firmware, protocol type, and functions that passed or failed. Include the date and version tested if known. Do not include device credentials, private network details or real personnel records.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

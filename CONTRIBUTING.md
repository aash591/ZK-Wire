# Contributing to ZK-Wire

Thank you for helping make attendance device integration accessible to more developers. Contributions of every size are welcome, especially compatibility reports, documentation corrections, and reproducible regression tests.

## Where to help

- Verify a device model or firmware and share a sanitized compatibility report.
- Improve transport reliability, error handling, record parsers, or streaming performance.
- Add synthetic protocol tests, TypeScript declarations, or integration examples.
- Improve the documentation for supported environments.
- Suggest new features or clarify protocol differences in [Issues](https://github.com/aash591/ZK-Wire/issues).

You don't need access to a physical terminal to contribute. The default test suite uses simulated devices.

## Getting started

1. Fork [aash591/ZK-Wire](https://github.com/aash591/ZK-Wire) and clone your fork.
2. Create a focused branch, for example `fix/attendance-parser`.
3. Make your change and add a regression test where appropriate.
4. Run the checks below and open a pull request describing what you changed and verified.

```sh
npm test
npm run check
npm run pack:check
```

Use Node.js 22 or 24 to match CI. ZK-Wire has no third-party runtime dependencies. Prefer minimal changes, existing coding conventions, and built-in Node.js modules unless a dependency is clearly justified.

## Compatibility reports

Please include the following where applicable:

- Manufacturer, device model, and firmware version.
- Node.js version and operating system.
- Legacy or encrypted session, and whether the device has a configured communication key (never provide the key itself).
- Operation attempted and expected/observed behavior.
- A minimal synthetic reproduction or sanitized error message.

Never attach raw network captures containing device credentials, real personnel information, card numbers, biometric templates, device serial numbers or private addresses. Do not submit vendor binaries or decompiled proprietary source. Contribute only code, tests and documentation you are entitled to share under MIT.

## Pull request checklist

- [ ] Scope is focused and explains the problem being solved.
- [ ] Automated tests and load checks pass.
- [ ] New behavior has a synthetic regression test or a clear explanation of testing limitations.
- [ ] Device writes and other state-changing behavior retain explicit authorization and safeguards.
- [ ] Documentation and compatibility claims reflect what was actually tested.
- [ ] No credentials, identifiable records, private captures, or unrelated vendor code are included.

For potential security vulnerabilities, avoid posting exploit details or sensitive data in a public issue; contact the maintainer privately through GitHub's security-reporting options where available.

## License

By submitting a contribution, you agree that the contribution may be distributed under the project's [MIT License](LICENSE). Contributors retain copyright in their own contributions. Please confirm you have the rights necessary to submit the material.

Respect other contributors, review changes constructively, and ask questions if something is unclear. Thanks for contributing!

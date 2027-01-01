# Contributing to ZK-Wire

Thanks for being here! Bug fixes, new device support, tests, and better documentation are all welcome. Even a simple compatibility report helps.

## Making changes

Fork the repository, create a branch, and open a pull request. For larger changes, start a discussion in [Issues](https://github.com/aash591/ZK-Wire/issues).

- Keep each change focused, follow the existing code style, and use Node.js built-ins where practical.
- Add a regression test for fixes and new behavior using simulated devices; only test real terminals you are authorized to administer.
- Explain what changed, how you tested it, and any limitations. Don't claim support for firmware you haven't verified.

Run the checks before submitting:

```sh
npm test
npm run check
npm run pack:check
```

## Reporting problems

Include the device model, firmware, Node.js version, operating system, expected behavior, and a sanitized error or reproduction. Never share communication keys, private network details, employee records, biometric templates, or proprietary vendor code.

By submitting a contribution, you confirm you have the right to share it under the [MIT License](LICENSE).

Happy contributing!

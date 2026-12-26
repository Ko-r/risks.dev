# Contributing

Corrections and ideas are welcome, and you don't need to write code to help.

## Report a mistake or suggest a guide

[Open an issue](https://github.com/Ko-r/risks.dev/issues/new/choose) and pick the form that fits. If a guide could harm someone who follows it, or you found a security problem, follow [SECURITY.md](SECURITY.md) instead.

A project we can make guides from needs a license that lets us share its work with credit: Apache-2.0, MIT, BSD, CC0, CC BY 4.0 or similar. We can't use CC BY-SA, GPL, non-commercial or "source available" material.

## Change something yourself

1. Read [docs/development.md](docs/development.md). It says which files are made by the build, so you don't edit those by hand.
2. Make the change. Corrections to a guide from the original library go in `scripts/corrections/`.
3. Check every command, option and link against the maker's own documentation, and link to that page in your pull request.
4. Run the build and `npm test`.
5. Open a pull request with one change in it.

## What we don't add

- Hidden text, or text that gives an AI orders. The tests look for both.
- Tools that run something, connect to another service or need a login. This server only returns text.
- Guides that are only useful for attacking systems without permission.
- Material without an open license, or without its author's credit.

## Style

Write short sentences in plain words. Say what a command does before showing it, and warn about commands that can disrupt a system. In code, prefer the simplest version that works, without new packages.

By contributing, you agree that your work is shared under the [Apache License 2.0](LICENSE). Everyone here follows the [code of conduct](CODE_OF_CONDUCT.md).

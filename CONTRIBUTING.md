# Contributing to OpenVNPKI

**English** · [Tiếng Việt](CONTRIBUTING.vi.md)

Thanks for helping. This page lists what we ask of every issue and pull request.

## A person opens and handles every issue and pull request

You may use AI tools to write code, commits, tests and docs.

The issue or pull request itself is different. You, a person, open it, and you handle it yourself: you answer questions, respond to review and decide what to change. We close without review any issue or pull request opened by a bot or an AI agent. That includes an agent acting through your own account.

Why: OVNP handles signing keys, and review time is short. Every change needs someone who understands it and can answer for it.

How it is checked:

- Every issue form and the pull request template has a box that starts with "I am a person, not a bot or AI agent". Tick it.
- A workflow closes an issue or pull request if that box isn't ticked or if a bot account opened it.
- If it closed yours by mistake, edit the description and tick the box. It reopens by itself.

The box is your word; we can't check it. Maintainers also close anything that is plainly run by an agent, ticked or not.

## Issues

- Use the [issue forms](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose).
- For a security problem, don't open a public issue. See [SECURITY.md](SECURITY.md).
- Never post a PIN, or anything from a real certificate: holder name, tax code (MST), ID number or serial. The CA name and the token model are enough.

## Pull requests

- To build, test and run OVNP with a software test token, see [docs/development.md](docs/development.md).
- Fill in the pull request template, including its checklist.
- User-facing text needs both English and Vietnamese. A doc with a Vietnamese twin (`.vi.md` or `README.VI.md`) is changed in both languages.
- Your contribution is licensed under the license of the files you change: MIT for code, CC BY 4.0 for `docs/protocol/`, LGPL-2.1-or-later for `adapters/opensc-castle/`.

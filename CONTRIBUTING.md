# Contributing to OpenVNPKI

[Tiếng Việt](CONTRIBUTING.vi.md)

Thanks for helping out. There isn't much here, but the first rule is strict, so please read it before you open anything.

## A person opens and handles every issue and pull request

You can use AI tools to write code, commits, tests and docs.

The issue or pull request itself is different. You, a person, open it, and you handle it yourself: you answer questions, respond to review and decide what to change. If a bot or an AI agent opens it, we close it without review, and that includes an agent acting through your own account.

The reason is that OVNP handles signing keys and there isn't much time for review. Every change needs someone who understands it and can answer for it.

Every issue form, and the pull request template, has a box that starts with "I am a person, not a bot or AI agent". Tick it. A workflow closes any issue or pull request where that box isn't ticked, or that a bot account opened. If yours was closed by mistake, edit the description and tick the box, and it reopens by itself.

We can't check the box; it's your word. Maintainers also close anything that's plainly being run by an agent, ticked or not.

## Issues

Please use the [issue forms](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). Security problems don't go in public issues; see [SECURITY.md](SECURITY.md).

Never post a PIN, or anything from a real certificate: the holder name, tax code (MST), ID number or serial. The CA name and the token model are enough.

## Pull requests

[docs/development.md](docs/development.md) explains how to build, test and run OVNP with a software test token. When you open the pull request, fill in the template, including its checklist.

Anything users see needs both English and Vietnamese text. If you change a doc that has a Vietnamese twin (`.vi.md` or `README.VI.md`), change both.

Your contribution is licensed under the license of the files you change: MIT for code, CC BY 4.0 for `docs/protocol/`, and LGPL-2.1-or-later for `adapters/opensc-castle/`.

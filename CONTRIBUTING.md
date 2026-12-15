# Contributing to tunnel-sso

Thanks for helping. Bug reports, fixes and ideas are all welcome. For a large change (a new way to sign in, a change to the flows or to a file format), open an issue first so we can agree on the shape before you write the code; the [roadmap](TODO.md) lists what is already planned. A security problem goes through [SECURITY.md](SECURITY.md), not an issue.

## Set up

You need Node 22.13 or newer. There is nothing to install.

```sh
git clone https://github.com/rbritta/tunnel-sso.git
cd tunnel-sso
node examples/demo.js --walk
```

## Run the tests

```sh
npm test                # everything, offline, on loopback
npm run test:coverage   # the same, with a coverage summary of src/ and bin/
npm run lint            # ESLint, fetched by npx
npm run test:types      # index.d.ts against the README's examples, TypeScript fetched by npx
npm run check:public    # English only, no personal data, in files, paths and commit messages
```

The tests start the hub and the apps on `127.0.0.1` with ephemeral ports, in temporary folders, and simulate the tunnel with the `cf-ray` and `cf-connecting-ip` headers the Cloudflare edge adds; they never reach anything but loopback. Keep it that way: a new rule gets a test that sends the request a browser would send. A private list of words the guard must also refuse can go in `.local/private-words.txt` (ignored by git). The guard keeps the Portuguese words it refuses as hashes, so it holds none itself; if it flags an English word by mistake, take that word's hash (`wordHash` in `scripts/check-public.mjs`) out of its list.

## Commits

One change per commit, with a message that says in plain English what changed and why it matters, in one short line (more below it when needed). A release commit starts with the version, as in `0.2.0: ...`.

## Pull requests

A pull request needs:

- tests for the new behavior, and, for a bug fix, a test that fails without the fix;
- `npm test`, `npm run lint`, `npm run test:types` and `npm run check:public` passing;
- a line in `CHANGELOG.md` under `Unreleased`;
- `docs/spec.md` updated when a rule changes, and the README and `AGENTS.md` when the API, an option or the behavior changes;
- no runtime dependency, and only made-up names and addresses in examples and tests.

[AGENTS.md](AGENTS.md) lists the invariants the code keeps (the three locks of the local door, tokens stored only as hashes, a code used once, an IP locked and never an account); they apply to people too.

## Releases

For maintainers: move the `Unreleased` notes into a new dated section of `CHANGELOG.md`, bump `version` in `package.json`, commit, then tag `vX.Y.Z` and push the tag. `release.yml` runs the tests and the guard and packs the tarball in a job with read access only; a second job, which runs no repository code, signs a build provenance attestation for that tarball (`gh attestation verify`) and creates the GitHub Release with that section as its notes and the tarball attached. It publishes to npm, by trusted publishing, only when the repository variable `NPM_PUBLISH` is `true`.

# Security policy

## Supported versions

Fixes go into the latest minor release only.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through GitHub instead: on the repository's **Security** tab, choose **Report a vulnerability** ([direct link](https://github.com/rbritta/tunnel-sso/security/advisories/new)).

Say which version or commit you used, what an attacker can do, and the smallest example that shows it. You will get an answer as soon as possible; once a fix is released, the advisory is published with credit to you, unless you would rather stay anonymous.

## What counts

tunnel-sso decides who gets into the apps behind a tunnel, so every request that reaches it is untrusted. These are in scope:

- a request through the tunnel that reaches a protected handler without a valid session, or with someone else's account;
- a request through the tunnel, or a web page in a browser on the same machine, that passes as local;
- an app session, a code or a secret of one installation or app that works at another;
- a code used twice, a code exchanged without its verifier, or a sign-in that returns to another origin;
- a page on another origin, a sibling subdomain included, that reads a protected response or makes a write the origin rule should refuse;
- a session token, a password or a secret written to a log, the access log or a page;
- a way to lock an account, to lock out a browser that signed in before, to make every sign-in wait or to make the hub fail for everyone with less than a flood of requests;
- a cookie planted under a previous cookie name (`cookies.previous`) that is accepted;
- a crafted cookie, header or form that crashes the hub or an app.

Out of scope: anything that needs a process already running on the machine (it is trusted by design), or a Cloudflare edge that lies about `cf-connecting-ip`. tunnel-sso trusts the edge's headers, the files of the installation and whoever can write them.

# Security policy

## Supported versions

Only the latest release receives security fixes. Upgrade to it before reporting an issue.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Report it privately through GitHub:
**Security → Report a vulnerability** on this repository (private vulnerability reporting).

Include what you need to reproduce it: the version, the configuration involved (without your secrets), the requests
sent and what you expected instead. You will get an answer as soon as possible; a fix is released before the details
are made public, and you are credited unless you prefer not to be.

## Deployment checklist

HiPe decides who may reach the applications behind it, so its own configuration matters as much as its code.

- Put a TLS reverse proxy in front of HiPe and set `HIPE_PUBLIC_URL` to its `https://` address (Secure session
  cookie).
- Set `HIPE_TRUSTED_PROXIES` to your proxies only, never to a network where clients live: a trusted address can
  choose the client address HiPe believes for forward authentication.
- With proxy sign-in (`HIPE_AUTH_PROXY_*`), make sure the proxy strips those headers from incoming requests, and that
  HiPe cannot be reached without going through it.
- Give each API credential the fewest scopes it needs and an expiry date; revoke the ones no longer used. Prefer the
  header forms to the token-in-URL routes, and restrict those routes at the proxy when a firewall needs them.
- Keep `HIPE_ROOT_API_KEY` unset unless you need it (break-glass), and keep MongoDB and Redis off public networks.
- Review whitelist entries: a broad one (`0.0.0.0/0`, `::/0`) lets everybody through forward authentication.
- Run the CrowdSec relay next to the CrowdSec LAPI only, reachable by HiPe only, with `RELAY_ALLOWED_LISTS` set.

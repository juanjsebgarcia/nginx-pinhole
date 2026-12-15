# How requests are judged

## The links

A link is the public address of the protected service, then `/?`, then a secret.

| Link | What it does |
|---|---|
| `https://media.example.com/?KEY` | Admits your current public IP address. `KEY` is one of the service's `keys`. |
| `https://media.example.com/?KEY:123456` | The same, with a one-time code, for services with `totp`. The code is needed only when logging in. |
| `https://media.example.com/?LOGOUT` | Removes your current IP address. Open it directly (a bookmark, the address bar, a link in an app) or from a page of your own domain; asked for by another site it is ignored (see [Ending access](#ending-access)). |
| `https://media.example.com/?<invite token>` | Opens an [invite](invites.md). |

Every device behind the same public IP address has access once one of them logs in. That is what makes a TV or a cast device work. On a shared network, such as a rental's Wi-Fi or mobile data, that includes other people's devices. They would still need the service's address and its own login, and the entry closes itself when its timeout runs out. The TV's app is given the plain address, without the key.

You must use HTTPS for the pinhole link. The link is the service's own address with the key or token added, so that service must be served over HTTPS. Over plain HTTP the key crosses the network in clear text, and anyone on the path can read it and replay it.

Any path works, not only `/`. Pinhole reads the key from the query string of whatever URL the proxy passes on in `X-Original-URI`.

## The host name in the link

The host name is the public name of the protected service. It has to lead back to your own reverse proxy from anywhere:

1. The name resolves to your home network's public IP address.
2. Your router forwards port 443 on that address to the reverse proxy.
3. The proxy has a proxy host for that name, with a certificate, and asks Pinhole before serving it.

| Option | How it works | Use it? |
|---|---|---|
| A name on your own domain | An `A` record (and `AAAA` for IPv6) for, say, `media.example.com`, pointing at your public IP. If the IP can change, something must update the record. | Yes |
| A dynamic DNS name | A DDNS provider gives you a name, and a client on your router or server keeps it pointing at your current IP. | Yes |
| The bare IP address | `https://203.0.113.7/?KEY`. | No |

Use a name, for two reasons:

- **It survives a change of IP address.** Most home connections change address now and then. A link, an app's server setting or a QR code that holds an IP address breaks when that happens.
- **Certificates are issued for names.** Let's Encrypt, through Nginx Proxy Manager or otherwise, validates a DNS name. Without a name there is no trusted certificate, so no HTTPS, and the pinhole link must use HTTPS.

### `publicUrl`

`publicUrl` in a service's policy is that same address, written once so Pinhole can show complete links:

```json
"publicUrl": "https://media.example.com"
```

| With `publicUrl` | Without it |
|---|---|
| Invite pages show `https://media.example.com/?<token>` and a QR code | Invite pages show `/?<token>` only, and no QR code |
| Check setup shows a complete link to open | Check setup shows `/?pinhole-probe=<token>` to add to the address yourself |

It is only used for display. It does not change which requests are admitted, and Pinhole never contacts it. It must be an `https://` URL, with no query, fragment or user name.

## Guessing is limited

Every wrong secret in the URL counts against the address it came from: a wrong key, a wrong one-time code, or an invite link that is unknown, expired, revoked or used by another address.

After 10 of them in 10 minutes, Pinhole refuses every login attempt from that address for the rest of those 10 minutes. The right key is refused too. IPv6 addresses are counted by /64. The lockout is logged once, at `warn`, and raises the [`failures` alert](alerts.md).

Guessing from many addresses is limited as well:

- **IPv6 prefixes.** One subscriber usually holds a whole /56 or /48. Once 30 wrong secrets have come from one /56 (at least three of its /64s), the whole /56 is locked out the same way; at 60 from one /48, the whole /48. A single /64 cannot lock out its neighbours.
- **Per service.** After 100 wrong secrets on one service within 10 minutes, from any number of addresses, the service looks at only one login attempt every 2 seconds for the rest of those 10 minutes and refuses the others at once. Nobody is locked out by this: a refused login works when tried again a moment later.
- **Per key.** On a service with `totp`, a right key with a wrong code means someone who has the key is guessing its code. After 30 of those for one key within 10 minutes, that key gets one attempt every 10 seconds for the rest of the window.
- **When many addresses guess at once.** Pinhole remembers up to 20 000 addresses with recent wrong secrets. When that is full, a new address with a key or code is refused until the oldest counts run out, rather than forgetting an address that is locked out.

These are logged once each, at `warn`. A household mistyping a key does not come near them.

What is never counted or refused for this reason:

- Requests with no key or code in the URL, and requests whose query is not an attempt to log in (next section).
- Devices that are already admitted. A TV that is let in keeps working while someone else on the network guesses.

### What counts as a wrong key

Apps send queries of their own all the time (`/Items?SortBy=Name&Limit=50`), and a household whose access has timed out sends many of them before anyone opens a link again. Those are not login attempts. Pinhole reads the query as a key, a code or an invite token only when both of these hold:

- **The query looks like `KEY` or `KEY:CODE`.** At most one `:`; no `=` and no `&`, the separators of an app's `name=value&name=value` (unless a key of the service has that character itself); and the part before the `:` is empty (a code alone) or at least as long as the shortest key of the service, up to 16 characters. Invite tokens are 43 characters, so they always qualify.
- **The request opens a page.** Browsers say what a request is for in `Sec-Fetch-Mode` and `Sec-Fetch-Dest`. A followed link, a typed address or a submitted form is a navigation to a document; an image, a script, a frame or a `fetch()` is not. A client that sends neither header (an older browser, a TV or phone app, `curl`) counts as opening a page.

Any other request is judged as a plain visit, exactly as if it had no query: an admitted address is let in, any other is refused. Nothing in its query is compared with the keys or invites, and nothing is counted, so it can neither log anyone in nor lock anyone out. That is also why this is safe: every request that could match a key is counted when it does not.

A key or invite link opened from another site, such as a link in webmail or a chat app, is a navigation like any other and works. It also counts when it is wrong: whatever the headers say, a guess that is looked at is a guess that is counted.

A code without a key (`?:123456`) counts as an attempt too.

One side effect on a shared network: in a holiday let, another guest who guesses wrongly 10 times stops anyone there from logging in for 10 minutes. People already admitted are not affected. During an attack from many addresses, a login may need a second try.

## The order of the rules

The first rule that applies decides.

1. `X-Forwarded-For` or `X-Original-URI` in more than one header line, an `h2c` upgrade (an `HTTP2-Settings` header, or `h2c` in `Upgrade`), no valid `X-Forwarded-For`, a malformed service name, no policy for the service, or an `X-Original-URI` that cannot be read as a URL: **refused**.
2. The IP is in `ipExclude`: **allowed**.
3. `geoAllow` is set and the IP is public and not from one of those countries, or its country is unknown: **refused**.
4. `geoDeny` is set and the IP is public and from one of those countries: **refused**.
5. The service has no keys: **allowed**, unless `totp` is set and the code in the URL is wrong or missing, or the address is locked out as in rule 8.
6. The key in the URL is `LOGOUT` and the visitor opened it directly or from the service's own domain: the IP is removed and **refused**. Asked for by another site, or not as a page, it is ignored and the request goes on as a plain visit.
   From here on, a query that is not an attempt to log in ([What counts as a wrong key](#what-counts-as-a-wrong-key)) is treated as no query at all.
7. The IP is on the list, has not timed out, and the key it logged in with has not expired: **allowed**.
8. The URL carries a key or code and the IP has made 10 wrong attempts in the last 10 minutes: **refused**, even when what it carries is right.
9. The key in the URL is a pending [invite](invites.md) of the service, or one whose guest logged out, opened from the address it is bound to: the IP is added and **allowed** once **Release** is pressed, with no one-time code and no key isolation. A redeemed invite opened from another IP is **refused**.
10. `totp` is set and the code in the URL is wrong or missing: **refused**.
11. The key in the URL is not one of the service's keys, or has expired: **refused**.
12. `keyIsolation` is on and another IP is using that key: **refused**.
13. Otherwise the IP is added to the list and **allowed**.

Addresses are compared in one canonical form, so every way of writing an IPv6 address is the same address, and an IPv4-mapped address (`::ffff:1.2.3.4`) is the IPv4 address. For the country rules, an IPv6 address that carries an IPv4 one (NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32`) is placed by that IPv4 address.

An `h2c` upgrade is refused because, once a proxy has passed it on, the connection becomes a tunnel straight to the service that the proxy never checks again. No browser asks for one; WebSocket upgrades are not affected.

If Pinhole is down, or answers anything other than 200, the proxy refuses the request.

A request with an unparsable URL or `Host` header gets a 400. Every path answers GET only, except `/release`, which answers HEAD the same way as GET (without the page), because nginx passes a visitor's HEAD of an invite link on to it unchanged.

## Ending access

Access ends when the fixed or the sliding timeout runs out, with `?LOGOUT`, with **Kick** in the admin panel, when an invite is revoked, or when a key expires or is removed from the policy file (at the next start). From that moment every new request is refused.

A request that is already running carries on. The proxy asks Pinhole once per request, when it starts, so a video already playing as a single download, an app's live connection (a WebSocket) or another long stream continues until it ends or the device disconnects. How to cut those at once: [WebSockets and long streams](proxy-setup.md#websockets-and-long-streams).

`?LOGOUT` needs no key, so Pinhole only honours it when the visitor opens it as a page, directly (a bookmark, the address bar, a link in an app) or from a page of the service's own domain, such as a dashboard on another subdomain. Browsers say where a request comes from in `Sec-Fetch-Site`. A `?LOGOUT` that another site asks for, with an image, a script or a link, is ignored, as is one that is not opened as a page: otherwise any web page a person on the admitted network opens could end that network's access, as often as it liked. A client that sends no `Sec-Fetch-*` headers is taken at its word.

A guest let in by an [invite](invites.md) who logs out has not used the invite up: opening the link again from the same address shows the **Release** button, until the invite's access ends.

## Where keys end up

A key travels in the address, so it is written wherever addresses are:

- **The browser's history** on the device that opened the link. On a device that is not yours (a hotel TV's browser, a borrowed laptop), clear the history afterwards, or use an [invite](invites.md), which works once.
- **The proxy's access logs.** nginx logs the whole address, query string included, for every request. Nginx Proxy Manager keeps a log per proxy host under `/data/logs`. Keep those logs private and short-lived, or log protected hosts without the query string: a `log_format` of your own with `$uri` in place of `$request_uri`.
- **Screenshots and chat messages** you send it in. Send it in a channel that does not fetch previews of links, or show the QR code of an invite instead.

Pinhole itself never logs the query string (see [Logs](#logs)). If a key may have been seen, replace it in the policy file and restart.

## The clock

Timeouts, invite deadlines, key expiry dates and one-time codes are all judged by the clock of the machine Pinhole runs on. A container uses the host's clock. Keep it right, with NTP, which every common operating system runs by default.

What a wrong clock does:

- **Stepped back,** an entry or an invite that ran out while nobody asked about it can be usable again until the clock catches up.
- **Running ahead, then corrected,** entries and invites made in the meantime last longer than they should, by the size of the error.
- **Off by more than a few seconds,** correct one-time codes are refused, because only the code of the current 30 seconds is accepted.

A small board without a battery-backed clock can start with an old time and correct it only when NTP answers. Start Pinhole only once the clock is set: on a system with systemd, enable `systemd-time-wait-sync` and start Docker after `time-sync.target`.

## Logs

Each decision is one JSON line with the visitor's IP address, the service and the reason.

- Keys and TOTP secrets are redacted.
- The query string of the visited URL, where keys and codes travel, is not logged at all. A line carries `orig_path` and `has_query` instead.
- When the key has a label the line carries it as `key_label`. Otherwise it says which key matched (`#0`, `#1`, ...).
- With `CONFIG_FILE`, every key of every service is redacted everywhere.
- In the header modes Pinhole only learns a service's keys from the request itself, so it cannot redact other services' keys. They stay out of the logs because the query string does, but a key typed into the URL path would show up.

## If you suspect trouble

1. **Stop Pinhole.** The proxy refuses everything while it cannot reach it.
2. **Change the keys,** then start it again. With `STATE_FILE`, entries of keys you removed are dropped when the database loads. To put everyone out, use **Kick everyone** on each service's page, or move the database aside before starting.
3. **Read the logs** and the Activity page.

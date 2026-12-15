# Proxy setup

The reverse proxy asks Pinhole about every request. It must send two headers of its own making, and must not let the visitor choose them:

| Header | Value | Why |
|---|---|---|
| `X-Forwarded-For` | The visitor's IP address, exactly one | Requests without one valid address are refused. |
| `X-Original-URI` | The URL the visitor asked for | This is where Pinhole looks for the key. |

The proxy picks the service with the name after `/verify?`. Plain `/verify` means the service called `default`.

## The Setup page

With the [admin panel](admin-panel.md) on, **Setup** (`/admin/setup`) is the quickest way to get this right. For every service it shows:

- **Nginx Proxy Manager:** what to paste into the proxy host's **Advanced** tab.
- **Plain nginx:** the same lines, with comments saying which block each part belongs in.
- **Caddy:** the block below, marked untested.
- A **Check setup** button, and when the proxy last asked about the service.

Each service is a section that folds away under its name. Closed, it says whether the proxy has asked about the service and, with [traffic accounting](traffic.md), whether its traffic messages arrive.

With traffic accounting on, the page starts with **Mandatory global traffic setup**: the one line Nginx Proxy Manager needs for all proxy hosts. It shows OK once Pinhole has accepted traffic messages, and "Not seen yet" with what to check until then.

<!-- screenshot: Setup page for one service, snippets and a passed check -->

Each snippet has a copy button, and can be selected and copied without scripts. With [traffic accounting](traffic.md) on, the snippets include the traffic lines with the right port.

The snippets hold only service names, Pinhole's address, ports and timeouts. They never hold a key, a TOTP secret, a token or the admin password.

### The address in the snippets

Pinhole cannot know the address the proxy reaches it at. The snippets say `http://nginx-pinhole:<PORT>`, the container's name on a shared Docker network (`hostname: nginx-pinhole` in the Compose example). If your proxy uses another name or address, set `PROXY_UPSTREAM`:

```yaml
    environment:
      - PROXY_UPSTREAM=http://192.168.1.10:3000
```

It changes the snippets only, not how Pinhole listens.

## Nginx Proxy Manager

Edit the proxy host, open the **Advanced** tab, and paste the snippet from the Setup page. For a service called `jellyfin`:

```nginx
auth_request /__auth;
location = /__auth {
  internal;
  proxy_pass_request_body off;
  proxy_set_header Content-Length "";
  proxy_set_header X-Original-URI $request_uri;
  # the visitor's own method: only a POST from an invite's Release button uses the invite
  proxy_set_header X-Original-Method $request_method;
  # the address of the connection itself, whatever real_ip settings say
  proxy_set_header X-Forwarded-For $realip_remote_addr;
  # only read by Check setup, to warn when real_ip changes the address
  proxy_set_header X-Pinhole-Remote-Addr $remote_addr;
  # each answer is about one visitor: never cached, even when the server caches
  proxy_cache off;

  # if Nginx Pinhole is down or stuck, refuse after seconds, not after nginx's 60
  proxy_connect_timeout 5s;
  proxy_read_timeout 10s;

  # "jellyfin" selects the service; replace nginx-pinhole:3000 with Nginx Pinhole's address
  proxy_pass http://nginx-pinhole:3000/verify?jellyfin;
}

# an invite link shows Nginx Pinhole's page with the Release button
error_page 401 = /__pinhole_release;
location = /__pinhole_release {
  internal;
  auth_request off;
  proxy_pass_request_body off;
  proxy_set_header Content-Length "";
  proxy_set_header X-Original-URI $request_uri;
  proxy_set_header X-Forwarded-For $realip_remote_addr;
  proxy_cache off;
  proxy_pass http://nginx-pinhole:3000/release?jellyfin;
}
```

Give each proxy host its own service. Two hosts that share a service share one list of admitted addresses.

The Advanced tab's text is placed inside the proxy host's `server` block, which is where these lines belong.

## The nginx snippet, line by line

For those who write their own configuration, or want to know what they pasted.

| Line | What it does | Without it, or if changed |
|---|---|---|
| `auth_request /__auth;` | Before serving any request of this `server`, nginx makes an internal sub-request to `/__auth`. A 2xx answer lets the request through; 401 or 403 refuses it. | Nothing is protected. The service is open to everyone. |
| `location = /__auth {` | Defines the location the sub-request goes to. The name is arbitrary, but must match the line above and must not be a path the protected service uses. | nginx refuses the configuration, or the check goes to the service itself. |
| `internal;` | Only nginx itself can use this location. A visitor asking for `/__auth` gets a 404. | Visitors can call the check directly and see its answers. |
| `proxy_pass_request_body off;` | Sends the check without the visitor's request body. Pinhole judges by address and URL only. | Every upload is sent to Pinhole as well as to the service. |
| `proxy_set_header Content-Length "";` | Removes the length header that announced that body. | Pinhole is told to expect a body that never comes, and checks of uploads and form posts can stall until the timeout. |
| `proxy_set_header X-Original-URI $request_uri;` | Passes on the URL the visitor asked for, query string included. This is the only place Pinhole looks for a key, a code, an invite token or `LOGOUT`. | Nobody can log in or out. Addresses already admitted keep working, so the fault is easy to miss. |
| `proxy_set_header X-Original-Method $request_method;` | Passes on the method of the visitor's request. An [invite](invites.md) link is used only by the POST its **Release** button sends; opening the link, or a preview of it, is a GET and uses nothing. | Invites work the old way: the first request that opens the link uses it, which can be a chat app fetching a preview. Pinhole logs a warning each time. |
| `proxy_set_header X-Forwarded-For $realip_remote_addr;` | Passes on the address of the connection: the visitor's public IP. This is the address Pinhole admits or refuses. See [Use `$realip_remote_addr`](#use-realip_remote_addr). | Missing: every request is refused. With `$remote_addr`: wherever nginx has `real_ip` settings, a client they trust can name any address in a header. With `$proxy_add_x_forwarded_for`: visitors who send the header themselves are refused. |
| `proxy_set_header X-Pinhole-Remote-Addr $remote_addr;` | Passes on the address nginx's `real_ip` settings make of the connection. Only **Check setup** reads it, to warn when the two differ; it never decides anything. | Check setup cannot warn about `real_ip` settings. Nothing else changes. |
| `proxy_cache off;` | Pinhole's answers are never cached, in this location or in the page location below. Each answer is about one visitor at one moment, and Pinhole marks every one `Cache-Control: no-store, private`; this line also covers a `proxy_cache` that the `server` or `http` block would otherwise pass down to these locations. | Harmless where nothing is cached. Where a `proxy_cache` is inherited, an answer that let one visitor in could be handed to the next one. |
| `proxy_connect_timeout 5s;` | Gives up connecting to Pinhole after 5 seconds. | nginx waits its default of 60 seconds before refusing when Pinhole is down. |
| `proxy_read_timeout 10s;` | Gives up waiting for Pinhole's answer after 10 seconds. | The same, when Pinhole is up but stuck. |
| `proxy_pass http://nginx-pinhole:3000/verify?jellyfin;` | Sends the check to Pinhole. `nginx-pinhole:3000` is Pinhole's address as the proxy sees it, and `PORT`. `/verify` is the endpoint. The word after `?` is the **service name**: it selects the entry of that name under `"services"` in the policy file, with its keys, timeouts and its own list of admitted addresses. | A wrong address: everything is refused. A service name that is not in the policy file: everything is refused. No `?name`: the service called `default` is used. |
| `error_page 401 = /__pinhole_release;` | Pinhole answers 401 to a pending invite link, and to the Release button that uses one. nginx's `auth_request` drops the body of that answer, so this line fetches the page to show from the location below instead. `=` passes on that location's own answer: the page, or the redirect into the service once the invite is released. | A guest opening an invite link sees nginx's plain "401 Authorization Required" and has no button to press. Keys and everything else work. |
| `location = /__pinhole_release {` | The location that fetches the page. Like `/__auth`, its name only has to match the line above and not be a path the service uses. | nginx refuses the configuration. |
| `auth_request off;` | The page request is not checked in its turn. | nginx asks `/__auth` about the page request, gets 401 again, and shows its plain error page. |
| `proxy_pass http://nginx-pinhole:3000/release?jellyfin;` | Asks Pinhole for the page of the invite in the visitor's URL. `/release` only reads: it never lets anyone in or counts anything. Use the same address and service name as for `/verify`. | A guest sees an error page instead of the Release button. |

nginx passes the visitor's own request headers on to `/__auth` as well, and Pinhole reads some of them: `User-Agent` (to tell link previews from guests) and the browser's `Sec-Fetch-Site`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest`, which say whether a request opens a page or comes from another site ([What counts as a wrong key](how-it-works.md#what-counts-as-a-wrong-key)). Do not add `proxy_pass_request_headers off;` or `proxy_set_header` lines that clear them.

Points that follow from this:

- **Fail closed.** If Pinhole cannot be reached, or answers anything but 200, nginx refuses the request. Nothing is ever let through by accident.
- **Where it goes.** All of it belongs in the `server` block of the protected service. `auth_request` can also go in a single `location` to protect only part of a service.
- **One service name per proxy host.** The service name is case-sensitive and must match the policy file exactly.
- **The address.** On a shared Docker network use the container name. Otherwise use the IP address and published port of the machine Pinhole runs on, and never one reachable from the internet.

## Plain nginx

Nginx needs the [`auth_request` module](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html) and the [`realip` module](https://nginx.org/en/docs/http/ngx_http_realip_module.html), whose `$realip_remote_addr` the snippet uses (nginx 1.9.7 or newer, from 2015). The packages from nginx.org, the official Docker image, the Debian and Ubuntu packages and Nginx Proxy Manager all have both. Check with:

```
nginx -V
```

and look for `--with-http_auth_request_module` and `--with-http_realip_module`. Without the second, `nginx -t` refuses the snippet with "unknown variable".

Put the same snippet in the `server` block of the protected service.

### Use `$realip_remote_addr`

`$realip_remote_addr` is always the address the TCP connection came from. `$remote_addr` is too, until a `real_ip` setting applies: then, for a connection from any address listed in `set_real_ip_from`, nginx replaces `$remote_addr` with whatever the request's `real_ip_header` says. That header is sent by the client.

Nginx Proxy Manager has such settings in its own `nginx.conf`, for every host: it trusts `X-Real-IP` from all private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and from the Cloudflare and CloudFront ranges. A device on your home network, anything that reaches nginx through Docker's port forwarding (where the connection appears to come from the Docker gateway), or anyone sending requests through Cloudflare or CloudFront could then name any address in `X-Real-IP`: one already admitted, one inside an `ipExclude` range, or a new one for every guess so that the lockout never catches up. With `$realip_remote_addr` none of that changes what Pinhole sees.

Do not use `$proxy_add_x_forwarded_for` either. When a visitor sends an `X-Forwarded-For` of their own, nginx appends to it, Pinhole sees a list and refuses the request. So that variable works for most visitors and fails for some.

The traffic log has the same reason to use `$realip_remote_addr` (see [Traffic](traffic.md)).

If a snippet from an earlier version is pasted in a proxy host, copy it again from the Setup page.

### Behind a CDN

If visitors reach nginx through a CDN such as Cloudflare, every connection comes from one of the CDN's addresses, and `$realip_remote_addr` is that address. All visitors would share a handful of addresses, and one login would admit everyone using the same CDN servers. Pinhole must then be given the visitor's address as the CDN reports it, and only the CDN may report it.

Set this up for the CDN alone:

- **Trust only the CDN's published ranges.** Never a private range, and never `0.0.0.0/0`: anything inside a trusted range can name any address.
- **Use the CDN's own header**, which the CDN always sets and overwrites: `CF-Connecting-IP` for Cloudflare, `CloudFront-Viewer-Address` for CloudFront (which carries a port; see AWS's documentation). Never `X-Real-IP` or `X-Forwarded-For`: Cloudflare passes a client's `X-Real-IP` on unchanged, and adds to a client's `X-Forwarded-For` instead of replacing it, so either one lets the client choose.
- **Then pass `$remote_addr`**, which these settings have made the visitor's address, in place of `$realip_remote_addr`, in the snippet and in the traffic log format.

For Cloudflare, in the `server` block of the service (in Nginx Proxy Manager, at the top of the Advanced tab, above the snippet):

```nginx
# Cloudflare's ranges, from https://www.cloudflare.com/ips/ (check them there: they change rarely, but they do)
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 103.21.244.0/22;
set_real_ip_from 103.22.200.0/22;
set_real_ip_from 103.31.4.0/22;
set_real_ip_from 141.101.64.0/18;
set_real_ip_from 108.162.192.0/18;
set_real_ip_from 190.93.240.0/20;
set_real_ip_from 188.114.96.0/20;
set_real_ip_from 197.234.240.0/22;
set_real_ip_from 198.41.128.0/17;
set_real_ip_from 162.158.0.0/15;
set_real_ip_from 104.16.0.0/13;
set_real_ip_from 104.24.0.0/14;
set_real_ip_from 172.64.0.0/13;
set_real_ip_from 131.0.72.0/22;
set_real_ip_from 2400:cb00::/32;
set_real_ip_from 2606:4700::/32;
set_real_ip_from 2803:f800::/32;
set_real_ip_from 2405:b500::/32;
set_real_ip_from 2405:8100::/32;
set_real_ip_from 2a06:98c0::/29;
set_real_ip_from 2c0f:f248::/32;
real_ip_header CF-Connecting-IP;
real_ip_recursive off;
```

and in the snippet below it:

```nginx
  proxy_set_header X-Forwarded-For $remote_addr;
```

`set_real_ip_from` in a `server` block replaces the list inherited from the `http` block for that server, so in Nginx Proxy Manager this also stops the stock private and CloudFront ranges from being trusted on that host.

Also make sure the service cannot be reached around the CDN. Anyone who connects to nginx directly from one of the CDN's ranges, or from an address you added, can still name an address; a firewall that lets only the CDN's ranges reach ports 80 and 443, or a tunnel such as Cloudflare Tunnel, closes that.

After the change, run **Check setup** from a phone on mobile data: the address it shows must be the phone's, not one of the CDN's.

## Caddy

Adapted from the original project's example and **not yet tested** against Pinhole. It goes inside the site block of the protected service, before `reverse_proxy`.

```
forward_auth http://nginx-pinhole:3000 {
  uri /verify?jellyfin
  method GET
  header_up X-Forwarded-For {http.request.remote.host}
  # the address as the visitor sent it, before any rewrite or handle_path
  header_up X-Original-URI {http.request.orig_uri}
  header_up Content-Length ""
  # forward auth passes on the visitor's own headers: these are not theirs to send
  header_up -X-Original-Method
  header_up -X-Pinhole-Remote-Addr

  # if Nginx Pinhole is stuck, refuse after seconds (Caddy already gives up connecting after 3s)
  transport http {
    response_header_timeout 10s
  }
}
```

| Line | What it does |
|---|---|
| `forward_auth http://nginx-pinhole:3000 {` | Asks Pinhole before handling each request. A 2xx answer lets it through; anything else is sent back to the visitor. |
| `uri /verify?jellyfin` | The endpoint, and after the `?` the service name from the policy file. |
| `method GET` | Pinhole only answers GET, whatever the visitor's own request was. |
| `header_up X-Forwarded-For {http.request.remote.host}` | The visitor's IP address, exactly one. It replaces anything the visitor sent. |
| `header_up X-Original-URI {http.request.orig_uri}` | The URL the visitor asked for, where Pinhole finds the key. `orig_uri` is the URL as it came in, before any `rewrite`, `uri` or `handle_path` in the site block changed it. |
| `header_up Content-Length ""` | The check carries no body, so it must not announce one. |
| `header_up -X-Original-Method` | `forward_auth` passes the visitor's own headers on to Pinhole. Pinhole reads the method from `X-Original-Method` before `X-Forwarded-Method`, so one sent by the visitor is removed. |
| `header_up -X-Pinhole-Remote-Addr` | The same for the header that only the nginx snippet sets, which Check setup reads. |
| `response_header_timeout 10s` | Refuse after 10 seconds if Pinhole is stuck. |

`{http.request.remote.host}` is always the address of the connection, whatever Caddy's `trusted_proxies` setting says. If Caddy sits behind another proxy or a CDN, that is the proxy's address, not the visitor's; the same caution applies as for nginx ([Behind a CDN](#behind-a-cdn)): trust only the CDN's ranges with `trusted_proxies` and `client_ip_headers CF-Connecting-IP`, and pass `{http.request.client_ip}` instead.

Invites need nothing more in Caddy: `forward_auth` sends the visitor's method as `X-Forwarded-Method` by itself, and hands Pinhole's page with the **Release** button, and the redirect after it, straight to the visitor.

## Docker and IPv6

Pinhole admits addresses, so it has to see each visitor's own. One common setup hides them: a proxy in a Docker container, with its ports published (`-p 443:443`) on a host that has IPv6, while Docker's networks have only IPv4. Docker then hands IPv6 connections to its *userland proxy* (`docker-proxy`), which opens a new IPv4 connection to the container from the network's gateway, such as `172.18.0.1`. Every IPv6 visitor arrives with that one address:

- one login, by anyone, lets every IPv6 visitor in;
- the country rules do not apply to it, as it is a private address;
- an `ipExclude` that covers private ranges lets every IPv6 visitor in without a key.

IPv4 visitors usually keep their own address, so the fault is easy to miss until someone on mobile data, which is often IPv6, logs in.

Pinhole warns about it in three places. **Check setup** fails "The address was the gateway of the proxy's own network" when the address it sees is the `.1` address of the network the proxy itself is on. The log has a `warn` line when that happens (once after a start, then at most once an hour). And every login with a key from a private address logs a `warn` line, as that is either a device at home or a hidden visitor.

Fix it in one of these ways:

- **Give the network IPv6**, so that Docker passes IPv6 connections on as they are: `enable_ipv6: true` and an IPv6 subnet on the proxy's network in the Compose file (for the default bridge, `"ipv6": true` and a `"fixed-cidr-v6"` subnet in `/etc/docker/daemon.json`).
- **Turn the userland proxy off** with `"userland-proxy": false` in `/etc/docker/daemon.json` and restart Docker. IPv6 visitors then cannot reach a container without IPv6 at all, rather than arriving under the gateway's address.
- **Run the proxy on the host's network** (`network_mode: host`), so that it sees every connection directly. Pinhole is then reached on the host's address, not by its container name: set `PROXY_UPSTREAM`.

On **Unraid**, the same applies to a proxy container (such as Nginx Proxy Manager) in Bridge mode when the server has IPv6 (**Settings > Network Settings**, network protocol IPv4 + IPv6): either give Docker IPv6 as well, or put the proxy on a custom network (`br0`) with an address of its own, so that it sees visitors directly. Not tested on Unraid itself: run Check setup afterwards to be sure.

After the change, run **Check setup** from a phone on mobile data with Wi-Fi off: the address must be the phone's.

## WebSockets and long streams

The proxy asks Pinhole once for every request, when the request starts. A WebSocket, a stream of server-sent events or a long download is one request, however long it runs, so nothing asks again while it is open.

So ending access, with **Kick**, `?LOGOUT`, an invite being revoked or a timeout running out, refuses every request that comes after it at once, but does not cut one that is already running. A video playing as a single download, an app's live connection (a WebSocket) or any other long stream carries on until it ends, or until the device or the service closes it. A stream also does not count as activity for the sliding timeout: only new requests do.

Many media servers and photo libraries use WebSockets. To pass them on:

- **Nginx Proxy Manager:** turn on **Websockets Support** on the proxy host.
- **Plain nginx:** in the `location` that proxies the service, `proxy_http_version 1.1;`, `proxy_set_header Upgrade $http_upgrade;` and `proxy_set_header Connection $connection_upgrade;`, with the usual `map $http_upgrade $connection_upgrade { default upgrade; '' close; }` in the `http` block.
- **Caddy:** nothing to do.

Pinhole refuses `h2c` upgrades, which would turn the connection into a tunnel that the proxy never checks again (see [the order of the rules](how-it-works.md#the-order-of-the-rules)). WebSocket upgrades are not affected.

### Cutting streams that are already open

When a stream must stop now, not when it ends by itself:

| How | What it does |
|---|---|
| Restart the proxy | Closes every open connection, everyone's. Devices that are still admitted reconnect on their own; the one you removed is refused when it tries. In Nginx Proxy Manager, restart its container. |
| Reload nginx with `worker_shutdown_timeout` | A plain reload (`nginx -s reload`) leaves the old workers serving their open connections until those end. With `worker_shutdown_timeout 30s;` in the main context of `nginx.conf`, a reload closes them after 30 seconds. |
| Stop the session in the service | Most media servers can end a playing session or sign a device out from their own dashboard. Restarting the service closes everything it serves. |
| Caddy `stream_timeout` | `reverse_proxy { stream_timeout 1h }` closes a WebSocket after an hour, however busy it is. Apps reconnect, and the reconnection is a new request that Pinhole judges. It applies to WebSockets only, not to downloads or server-sent events. |

nginx's `proxy_read_timeout` does not help here: it only closes a connection that has been quiet for that long, and a playing video or a live connection with keep-alive messages never is.

## When an address changes

nginx looks up the names in `proxy_pass` and `access_log syslog:server=` once, when it loads its configuration, and keeps using the addresses it found. Nginx Proxy Manager does the same.

If Pinhole's container is recreated (an image update on some setups, a change of network, a restore) it can get a new address on the Docker network, and nginx keeps asking the old one. Usually nothing answers there and every request is refused. But if another container takes over the old address, nginx asks that container instead, and its answer decides: one that answers 200 to `/verify` lets everyone in.

So:

- **After recreating Pinhole, reload or restart the proxy** (in Nginx Proxy Manager, restart its container), or
- **give Pinhole a fixed address** on the shared network and use that address in the snippets: `ipv4_address` under the network in Compose, or a fixed IP for the container on Unraid's custom network, with `PROXY_UPSTREAM` set to match.

The same holds for the protected services themselves: after one of them gets a new address, reload the proxy, or nginx keeps sending its visitors to the old one.

## Checking the setup

**Check setup** proves whether the proxy is wired correctly.

1. Press **Check setup** for the service. The page shows a link, `<publicUrl>/?pinhole-probe=<token>`. Without a [`publicUrl`](configuration.md#service-settings) it shows `/?pinhole-probe=<token>` to put after the service's public `https://` address.
2. Open the link on a phone using mobile data, with Wi-Fi off, so the request comes from outside your network. The phone will most likely show "403 Forbidden". That is expected: **the link lets nobody in**.
3. Press **Refresh** on the Setup page, or switch **Live** on.

The page shows a checklist, and for everything that is wrong, what to change:

| Check | What a problem looks like |
|---|---|
| The request reached Pinhole | Nothing arrived within 10 minutes: the snippet is not on that proxy host, or the address after `proxy_pass` is wrong. |
| `X-Original-URI` arrived | "No X-Original-URI: add `proxy_set_header X-Original-URI $request_uri;`". |
| The proxy asked for this service | "Request reached Nginx Pinhole as /verify?default but this is the jellyfin service". |
| `X-Forwarded-For` was one valid address | Missing, not an IP address, or a list: "use `$realip_remote_addr`, not `$proxy_add_x_forwarded_for`". |
| The address was a visitor's, and public | "X-Forwarded-For was 172.18.0.5, which is your proxy's own address". A private address is a warning: the link was opened from the home network, or something in front of the proxy (a router, Docker's port forwarding, another proxy) hides visitors' addresses. The fix is to let visitors reach the proxy directly; if another proxy or a CDN must stay in front, trust it alone as in [Behind a CDN](#behind-a-cdn), never a whole private range. |
| `real_ip` changes the visitor's address | A warning when nginx's `real_ip` settings turn the connection's address into another one, read from a request header (the snippet passes both). Pinhole uses the connection's address, so nobody can choose theirs; but behind a CDN every visitor would share the CDN's addresses: see [Behind a CDN](#behind-a-cdn). |
| `x-nipw-*` headers | With a config file none should arrive. If some did, the proxy passes a visitor's headers through: harmless with a config file, dangerous with `LEGACY_HEADERS`. |

It also shows the browser family that opened the link and the answer Pinhole gave.

One thing the check cannot see: a phone sends no `X-Forwarded-For` of its own, and then `$proxy_add_x_forwarded_for` gives the same single address as `$realip_remote_addr`. A pass does not prove which of the two the proxy uses. Compare the proxy host with the snippet.

The Setup page and the Services page also say when the proxy **last asked** about each service in ordinary traffic. A service the proxy has never asked about ("Never") stands out.

### How the check is kept safe

- A check can only be started from the admin panel. The token is 32 random bytes, works once, for 10 minutes. One can be waiting per service, at most 20 in all.
- The request carrying the link is judged as a visit without a key. A stranger gets the usual 403. It is not counted as a wrong key.
- An unknown or expired token is a wrong key like any other, counted and [limited](how-it-works.md#guessing-is-limited) as such.
- The token and the results live in memory only. They are never written to logs, the database, alerts or the activity feed.
- Nothing new is served on the `/verify` port for it.

## Test endpoints

Two endpoints exist for testing a proxy: `/approve` always answers 200 and `/reject` always answers 403.

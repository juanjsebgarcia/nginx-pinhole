<!-- Draft of the first post of the Unraid forums support thread (Docker Containers section).
     Suggested title: [Support] juanjsebgarcia - Nginx Pinhole
     Not posted anywhere yet. Replace the links marked REPLACE once the thread exists. -->

# [Support] juanjsebgarcia - Nginx Pinhole

**Nginx Pinhole** lets one device through your reverse proxy by its IP address, for a while.

Nginx Proxy Manager asks Pinhole about every request to a protected service (nginx `auth_request`). A visitor who opens a link that carries a secret key, such as `https://jellyfin.example.com/?THE-KEY`, gets their public IP address let in for a few hours. Everyone else gets a 403 and never sees the app at all.

It exists for the devices that cannot use a VPN or a login page: the TV in a hotel room or a holiday let, a relative's smart TV, a media app that only takes a server address. You send a link (or make a one-off invite with a QR code on the admin pages), they open it once on that network, and the TV works.

- Project and full documentation: https://github.com/juanjsebgarcia/nginx-pinhole
- Image: `ghcr.io/juanjsebgarcia/nginx-pinhole`
- Licence: EUPL-1.2

## Read this first

IP whitelisting is weak authentication. It is better than leaving a service open to the whole internet and worse than almost everything else.

- **The protected app must keep its own login.** Pinhole only hides the app from the rest of the internet. Letting an address in lets in everyone behind it: the whole hotel, the whole office, the whole mobile cell.
- The key travels in the URL, so it ends up in browser history. Use long random keys, one per person (`openssl rand -hex 32`), or invites for one-off guests.
- Serve the service over HTTPS only.
- If a VPN (WireGuard, Tailscale) or a login provider (Authelia, Authentik) works for the device, use that instead.

## Requirements

- Nginx Proxy Manager (or any nginx with the `auth_request` module) already serving the service you want to protect.
- A custom Docker network that NPM and Pinhole are both on. If you do not have one: `docker network create proxynet` in the Unraid terminal, set **Settings → Docker → Preserve user defined networks** to **Yes** (Docker has to be stopped to change it; without it the network is removed when Docker restarts), and put NPM on it.
- A policy file, `pinhole.json`, that says which services exist and which keys open them.

## Install

1. **Create the policy file first.** The container refuses to start without it. In `/mnt/user/appdata/nginx-pinhole/config/` create `pinhole.json`:

   ```json
   {
     "services": {
       "jellyfin": {
         "keys": [{ "label": "Mum", "key": "paste-a-long-random-key-here" }],
         "fixedTimeout": "3h",
         "slidingTimeout": "30m"
       }
     }
   }
   ```

   Service names are letters and digits only. Every setting is described on the project's Configuration page (`docs/configuration.md`). The file holds secrets; from the Unraid terminal:

   ```
   chown -R nobody:users /mnt/user/appdata/nginx-pinhole
   chmod 600 /mnt/user/appdata/nginx-pinhole/config/pinhole.json
   ```

2. Install **nginx-pinhole** from the Apps tab.
3. **Network Type:** choose the custom network NPM is on (for example `proxynet`).
4. **Admin password:** at least 12 characters.
5. Leave the rest as it is and press Apply.

## Wire it into Nginx Proxy Manager

1. Open the WebUI (port 3001) and sign in as user `admin` with your password.
2. Go to **Setup**. For each service it shows the text for Nginx Proxy Manager, with the service's name and Pinhole's address filled in.
3. Copy it into the proxy host's **Advanced** tab in NPM and save.
4. Back on the Setup page, press **Check setup** and open the link it shows on a phone on mobile data (Wi-Fi off). The phone shows 403, which is expected; the Setup page then tells you whether NPM is wired correctly and what to change if not.
5. Open `https://your.site/?your-key`. Your address is now let in.

## How the template is set up, and why

- **Port 3000 (the verify port) is not published.** NPM reaches it over the shared Docker network as `http://nginx-pinhole:3000`. Nothing else needs it, and it should not be reachable from your LAN or the internet.
- **Port 3001 (the admin pages) is published on every address of the server**, for your own network. Do not forward it on your router. The pages are plain HTTP and the password travels with every request (HTTP Basic authentication), so anyone who can watch your network can read it. From outside, use a VPN. Or remove the port mapping and reach the pages through NPM instead: a proxy host for `http://nginx-pinhole:3001` with a certificate, Force SSL and an access list that admits only your own addresses.
- **It is limited to 256 MB of memory** (`--memory=256m` in Extra Parameters). It uses about 80 MB at rest and stayed under 150 MB under heavy load in testing.
- **It runs as `nobody:users` (99:100)** through `--user 99:100` in Extra Parameters, so it can read and write the appdata folders the way Unraid creates them. The image's own default is user 65532, which could not write to them.
- **It is locked down:** read-only filesystem, no capabilities, no new privileges (also in Extra Parameters). The only writable place is the State folder.
- **The time zone** comes from Unraid automatically.
- **The image has no shell**, so the Console button does not work. Use the Logs button.

### If NPM is on the default bridge network

Containers on Unraid's default `bridge` cannot find each other by name. Moving NPM to a custom network is the better fix. If you cannot: edit the container, press **Add another Path, Port, Variable, Label or Device**, publish port 3000 on Docker's bridge address only, by adding `-p 172.17.0.1:3000:3000` to **Extra Parameters**, and (in the advanced view) set **Address the proxy uses** to `http://172.17.0.1:3000`. Do not add an ordinary Port mapping for 3000: that publishes it on every address of the server, and then any device on your LAN can ask Pinhole about visitors, log them out, and guess keys without going through NPM. Never forward it on your router.

## Optional extras (advanced view)

- **Alerts** to ntfy or a webhook for logins, lockouts and invites.
- **Traffic accounting:** how much data each visitor and key uses, from nginx's access log. The Setup page shows the lines for NPM. Set **Traffic: who may send** to NPM's address or your custom network's range; left empty, any device on your network can make up traffic figures (they never decide who gets in).

Both are described in the project documentation (`docs/alerts.md` and `docs/traffic.md`).

## Troubleshooting

- **The container stops straight after starting.** Read its log: it prints one line that says what is wrong (no policy file, a mistake in it, a password that is too short, a State folder it cannot write to) and exits, rather than run with a configuration that might be weaker than you meant.
- **`Cannot read CONFIG_FILE`:** the file is not at `/mnt/user/appdata/nginx-pinhole/config/pinhole.json`, or is not readable by `nobody:users`.
- **NPM shows the proxy host as offline after pasting the snippet:** nginx could not find `nginx-pinhole`. The two containers are not on the same custom network, or the container has another name.
- **Everyone gets a 403, the key too:** use Check setup. Most often the snippet is on the wrong proxy host or names the wrong service.
- **Check setup says "the gateway of the proxy's own network", or the log warns about it:** NPM does not see the visitors' own addresses. Most often NPM is in Bridge mode on a server with IPv6, and Docker passes every IPv6 visitor on from the bridge's gateway (`172.17.0.1` or similar), so one login would let all of them in. Give Docker IPv6 as well, or put NPM on a custom network with an address of its own; see "Docker and IPv6" in the proxy setup documentation.
- **Everyone gets an error after updating or recreating the container:** NPM looked up `nginx-pinhole` when it started and may still use the old address. Restart NPM after Pinhole gets a new address.

## Where to ask

- Questions about running it on Unraid: this thread.
- Bugs and feature requests: https://github.com/juanjsebgarcia/nginx-pinhole/issues
- A security problem: please report it privately through the repository's Security tab, not here.

When asking for help, post the container's log (keys are redacted from it) and your Unraid version. **Never post your `pinhole.json`, a key, or a link that contains one.**

## Credits

Nginx Pinhole is a hardened fork of [nginx-ip-whitelister](https://github.com/zuavra/nginx-ip-whitelister) by zuavra, who had the idea and wrote the original. Country data is IP Geolocation by DB-IP.

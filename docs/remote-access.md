# Remote access

The dashboard listens only on the host itself. [Tailscale Serve](https://tailscale.com/kb/1312/serve) lets your own devices reach it over HTTPS, without opening it to your local network or the internet.

## Set it up

You need Tailscale running on the host, with MagicDNS and HTTPS certificates enabled for your tailnet.

1. Turn on Tailscale Serve. The script prints your dashboard address:
   ```bash
   ./scripts/setup-tailscale-serve.sh
   ```
2. Restart Watchdog with that address, so it accepts changes made from it:
   ```bash
   WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" \
   WATCHDOG_CORS_ORIGINS="https://<node>.<tailnet>.ts.net" \
   WATCHDOG_ADMIN_TOKEN="<long random secret>" \
   ./scripts/run-podman.sh
   ```
3. Open `https://<node>.<tailnet>.ts.net` on your phone.

`WATCHDOG_ADMIN_TOKEN` is optional but recommended. Without it, anyone on your tailnet who can reach the host can read and change everything in the dashboard.

| Option | Effect |
|---|---|
| `--status` | Show the current setup |
| `--off` | Turn off this port only |
| `--force` | Replace something else already using the port |
| `WATCHDOG_TAILSCALE_PORT=8443` | Use another HTTPS port. Include it in `WATCHDOG_CORS_ORIGINS`. |

## Install the app and get notifications

1. In your phone's browser menu, choose **Add to Home Screen**, then open the app from there.
2. Go to **Settings → Mobile Web Push** and choose **Enable Push on This Device**.

By default only `suspicious` alerts are pushed. You can change this in Settings.

Notifications are encrypted for your device and delivered through your browser vendor's push service, so the Watchdog host needs internet access. The signing keys are created on first use in `data/.vapid_keys.json`. Devices that the push service reports as gone are removed automatically.

## Without Tailscale

You can set `WATCHDOG_HTTP_BIND` to a LAN address, but the start script refuses unless `WATCHDOG_ADMIN_TOKEN` is also set. This is plain HTTP, so the token and your DNS history cross the network unencrypted, and phone notifications will not work. A reverse proxy with HTTPS on the same host is a better choice; set `WATCHDOG_CORS_ORIGINS` to its address.

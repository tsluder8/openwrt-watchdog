# Remote access

The dashboard listens only on the host itself. [Tailscale Serve](https://tailscale.com/kb/1312/serve) lets your own devices reach it over HTTPS, without opening it to your local network or the internet.

## Set it up

You need Tailscale running on the host, with MagicDNS and HTTPS certificates enabled for your tailnet.

1. Find your dashboard address. This changes nothing yet:
   ```bash
   ./scripts/setup-tailscale-serve.sh --status
   ```
2. Restart Watchdog with that address, plus any other settings you use:
   ```bash
   WATCHDOG_ALLOWED_INGEST_IPS="192.168.1.1" \
   WATCHDOG_CORS_ORIGINS="https://<node>.<tailnet>.ts.net" \
   ./scripts/run-podman.sh
   ```
   This turns on [sign-in](#sign-in) and creates an admin token.
3. Turn on Tailscale Serve. The script stops if the running dashboard does not require sign-in:
   ```bash
   ./scripts/setup-tailscale-serve.sh
   ```
4. Show the token on the host, then open the dashboard there and sign in with it:
   ```bash
   ./scripts/show-admin-token.sh
   ```
5. [Add your phone](#add-a-phone-or-another-device) with a one-time code.

| Option | Effect |
|---|---|
| `--status` | Show the current setup |
| `--off` | Turn off this port only |
| `--force` | Replace something else already using the port |
| `WATCHDOG_TAILSCALE_PORT=10443` | Use another HTTPS port. Include it in `WATCHDOG_CORS_ORIGINS`. If you use `8443`, Watchdog cannot use it for its [encrypted upload port](./configuration.md#encrypted-upload-port) unless you move that to another port. |

## Sign-in

Anyone who can open the dashboard can read your DNS history and change settings. When you set `WATCHDOG_CORS_ORIGINS`, or a `WATCHDOG_HTTP_BIND` other than this computer, the start script therefore makes sure there is an admin token. It uses the first of these:

1. `WATCHDOG_ADMIN_TOKEN`, if you set it.
2. The file `.admin_token` in your data folder, normally `data/.admin_token`.
3. A new random token, saved in that file. The script prints where it is, but not the token.

Sign-in then applies on the host too.

**Getting the token:** run `./scripts/show-admin-token.sh` on the host, or add `--copy` to put it on the clipboard. Treat it like a password: do not send it by chat or email. Phones do not need it: [add them with a code](#add-a-phone-or-another-device).

**How long it lasts:** 12 hours, or until Watchdog restarts. With **Stay signed in on this device**, it lasts 30 days after you last use it, up to 180 days after you signed in, and survives restarts. Use this only on your own devices. Watchdog remembers at most 100 of these sign-ins and drops the least recently used.

**Signing out:** **Sign Out** ends the sign-in on that device only. **Settings → Sign out everywhere** ends it on every browser and phone. Notifications and scripts that send the token keep working.

**Changing the token:** delete the file, or change `WATCHDOG_ADMIN_TOKEN`, and run the start script again. Every device then has to sign in with the new token. If someone else may know the old token, change it instead of only signing out everywhere, and do not reuse an old one.

**Updating a setup that had no token:** the first restart creates one, and every browser and phone has to sign in. Phones that already get notifications keep getting them. Scripts that call the API must send the token as `Authorization: Bearer <token>`. MCP clients keep using their own token.

**Using it without sign-in:** if nobody else can reach the proxied address, set `WATCHDOG_ALLOW_UNAUTHENTICATED_PROXY=1` for both scripts, and delete `.admin_token` if it exists. The dashboard shows a notice, which you can dismiss in each browser. This works only while the dashboard listens on this computer; any other `WATCHDOG_HTTP_BIND` still gets a token.

If your proxy runs without `WATCHDOG_CORS_ORIGINS`, the start script cannot know about it. Set that, or a token.

## Add a phone or another device

A browser that is signed in can sign in another device with a one-time code. The admin token stays where it is.

1. On the signed-in browser, open **Settings → Add a device**.
2. Scan the QR code with the phone's camera and open the link.
3. Check that the phone shows the same code, then choose **Sign In**. **Stay signed in on this device** is already on.

The signed-in browser then says **Device added**. If the phone cannot scan, open the address shown there on the phone, choose **Use a code**, and type the code.

A code works once, for 5 minutes. It is cancelled when you close the dialog, make a newer code, sign out of the browser that made it, or restart Watchdog, and after 10 wrong attempts. Continue only with a code you just made yourself. If someone sends you such a link, do not use it.

**On the Watchdog computer:** other devices cannot open `127.0.0.1`, so the QR code uses the HTTPS address from `WATCHDOG_CORS_ORIGINS`. If you set several, choose one. If you set none, [set up remote access](#set-it-up) first.

**App on the home screen:** on iPhone and iPad, the app may not share Safari's sign-in. [Add it to the home screen](#install-the-app-and-get-notifications) first, open it from there, choose **Use a code**, and type the code. On Android, an app installed from Chrome normally shares its sign-in; if it asks you to sign in, do the same.

**Lost phone:** on another signed-in browser, choose **Settings → Sign out everywhere**, and remove the phone under **Settings → Mobile Web Push** to stop its notifications. Then sign in with the token on the host and add your other devices again. You do not have to change the token, because a phone added with a code never had it. If you typed or saved the token on that phone, [change it](#sign-in).

**Without a second signed-in browser:** save the token in a password manager that syncs to the phone, and sign in with it.

## Install the app and get notifications

1. In your phone's browser menu, choose **Add to Home Screen**, then open the app from there.
2. Go to **Settings → Mobile Web Push** and choose **Enable Push on This Device**.

By default only `suspicious` alerts are pushed. You can change this in Settings.

Notifications are encrypted for your device and delivered through your browser vendor's push service, so the Watchdog host needs internet access. The signing keys are created on first use in `data/.vapid_keys.json`. Devices that the push service reports as gone are removed automatically.

Now and then a browser renews its notification address in the background. If you are signed out at that moment, or Watchdog is unreachable, the phone shows **Watchdog alerts are paused**. Open the dashboard and sign in, and it repairs itself.

## Without Tailscale

You can set `WATCHDOG_HTTP_BIND` to a LAN address, and the start script then always requires [sign-in](#sign-in). This is plain HTTP, so the token, device codes, and your DNS history cross the network unencrypted, and phone notifications will not work. A reverse proxy with HTTPS on the same host is a better choice; set `WATCHDOG_CORS_ORIGINS` to its address.

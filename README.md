# Girafana Relay

Turns Alertmanager and Grafana Alerting webhooks into instant push notifications for the
[Girafana](https://girafana.app) app on iPhone, iPad and Mac, including iOS Critical Alerts for
paging alerts.

Without the relay, Girafana checks for alerts when iOS lets it run in the background, which can
be hours apart. With it, an alert reaches the phone seconds after Alertmanager sends it.

```
Alertmanager / Grafana ──webhook──▶ relay ──APNs──▶ iPhone, iPad, Mac
```

The same program runs two ways:

- **Hosted**, as `relay.girafana.app`. It holds Girafana's APNs key and the list of devices.
  Alertmanager or Grafana posts to it directly. Nothing to run yourself.
- **Your own relay** (forwarding mode), next to your Alertmanager. It seals each alert with a key
  only your devices have and hands it to `relay.girafana.app`, which passes it to Apple without
  being able to read it. It needs no Apple account, no APNs key and no public address. See
  [Running your own relay](#running-your-own-relay).

Only Girafana's APNs key can send pushes to the App Store app, so every push goes through
`relay.girafana.app` in the end. Your own relay decides what it can see: nothing but sealed text.

## What it keeps

- Per device: a random id, a hash of its secret, the APNs device token, sandbox or production,
  and the platform.
- Per webhook: an id, hashes of its URL token and its join token, and when the last alert
  arrived (so the app can show that the webhook is set up).
- Per webhook: whether your own relay uses it, after which it takes only sealed alerts.
- Per device and webhook: the app's id for the server (a random UUID), and whether Critical
  Alerts and "resolved" pushes are on. The app doesn't send server names: its notification
  extension adds the name on the device. (The API still takes an optional `label`, shown as the
  subtitle, for other clients.)

Alert content passes through memory on its way to Apple and is never written to disk or logged.
The log shows counts only (`status=firing alerts=3 delivered=2`). Device secrets and webhook
tokens are stored as SHA-256 hashes, so the data file cannot be used to send or receive pushes.

None of it has to survive. If the relay loses its data, the apps put it back: a device the relay
doesn't know registers again, and a webhook comes back under the same URL from the first device
that still has it (see [API](#api)). Pushes pause until then; Alertmanager and Grafana
keep retrying alerts that are still firing, so those arrive once a device is back.

Standard library only, no dependencies.

## Notifications

One webhook call becomes one push. Alertmanager already groups related alerts into one call.

| Webhook | Title | Interruption level |
| --- | --- | --- |
| 1 alert firing, `severity` is `critical`, `crit`, `page`, `p1`, `sev1` or `emergency` | Critical Alert: DiskFull | critical, if the device turned Critical Alerts on, else time-sensitive |
| 1 alert firing, any other severity | Alert Firing: HighCPU | time-sensitive |
| several firing | 5 Alerts Firing, 1 Critical (or 2 Critical Alerts Firing when all are) | as above |
| resolved | Alert Resolved: DiskFull | passive (no sound), only to devices that want resolved pushes |

The body is the alert's `summary` annotation, else `description`, else its `instance` and `job`
labels. A later push for the same alert group replaces the earlier notification, so repeats never
stack up. When Apple could not be reached for one of the devices, the relay answers `502` and
Alertmanager retries; the retry goes only to the devices that did not get it yet.

Each push also carries the alert names (`girafana.alerts`), when the relay sent it (`girafana.t`,
so a push that waited at Apple isn't taken for a newer firing) and `mutable-content`, so the app's
notification extension runs before it appears: it adds the server's name and notes which alerts
the push showed. Girafana keeps checking for alerts in the background as a fallback and skips the
ones a push already showed, even after the notification was cleared.

Critical Alerts ignore the mute switch and Focus. They need Apple's Critical Alerts entitlement
in the app and the user's permission on the device.

## Connecting Alertmanager or Grafana

The app shows the webhook URL for each Grafana server under Settings > Instant Push. The URL is a secret: anyone who has it can send notifications to your devices.

Alertmanager:

```yaml
receivers:
  - name: girafana
    webhook_configs:
      - url: https://relay.girafana.app/v1/webhook/gfr_…
        send_resolved: true
```

or keep the token out of the config file:

```yaml
      - url: https://relay.girafana.app/v1/webhook
        http_config:
          authorization:
            credentials_file: /etc/alertmanager/girafana-token
```

Grafana Alerting: Alerting > Contact points > New contact point > Integration "Webhook", paste
the URL, save, then use it in a notification policy. "Test" on the contact point sends a test
alert through the relay.

## Plain messages in the ntfy format

A webhook URL also accepts plain messages in the format [ntfy](https://ntfy.sh) uses. A script or
service that posts to an ntfy topic can switch by changing only the URL: replace
`https://ntfy.sh/<topic>` with your webhook URL, or set `https://relay.girafana.app/v1/webhook` as
the server and the `gfr_…` token as the topic.

```sh
curl -H "Title: Backup failed" -H "Priority: high" -d "nightly run stopped at 03:12" \
  https://relay.girafana.app/v1/webhook/gfr_…
```

- The request body is the message text and must be UTF-8. Title, priority, and click URL come from
  the `Title`, `Priority`, and `Click` headers, the other names ntfy accepts for them (such as
  `X-Title`, `t`, and `p`), or the query parameters `?title=`, `?priority=`, and `?click=`. When
  the body is empty, the `Message` header or `?message=` carries the text. Header values can be
  RFC 2047 encoded (`=?UTF-8?B?…?=`) for characters outside Latin-1.
- ntfy's JSON form works too, with the fields `message`, `title`, `priority`, and `click`. Other
  fields, such as `topic` and `tags`, are ignored: the token goes in the URL or in an
  `Authorization: Bearer` header, not in `topic`.
- Priority `5`, `max`, or `urgent` arrives like a critical alert: a Critical Alert on devices with
  Critical Alerts turned on, otherwise time sensitive. `4` or `high` is time sensitive, `3` or
  `default` is an ordinary notification, and `2`, `low`, `1`, or `min` arrives without sound.
- Tags, attachments, actions, delays, email, and Markdown are ignored. A click URL must use `http`
  or `https`; the push carries it as `girafana.click`, with `girafana.kind` set to `message`.
- Sending the same message again replaces the earlier notification instead of stacking under it.
- A payload with an `alerts` list is always read as an alert, even when it also has a `title` or
  `message` (Grafana's payload has both).

Your webhook URL is secret, and unlike an ntfy topic it can only send: knowing it does not let
anyone read what you send. A webhook used by [your own relay](#running-your-own-relay) accepts only
sealed alerts, not plain messages.

## Running your own relay

Add the relay to the compose file that runs Alertmanager or Grafana, with the token and key the
app shows under Settings > Instant Push > your server > Your Own Relay:

```yaml
services:
  girafana-relay:
    image: ghcr.io/girafana/girafana-relay:1.0.0
    restart: unless-stopped
    environment:
      RELAY_FORWARD_TOKEN: gfr_…
      RELAY_SEAL_KEY: gfk_…
```

```sh
docker compose up -d
docker compose exec girafana-relay /girafana-relay -test   # a test push to your devices
```

`-test` asks the running relay over HTTP, as Alertmanager would: first without credentials,
which it must refuse, then with them. Use a version tag, not `latest`: `docker compose up -d`
keeps running an image it already has, and relays before 1.0.0 take alerts without credentials.

Point Alertmanager at it with the credentials (`gfi_…`) the app shows next to its configuration.
The relay takes only requests that carry them, and answers anything else with `401`.

```yaml
receivers:
  - name: girafana
    webhook_configs:
      - url: http://girafana-relay:8080/v1/webhook
        send_resolved: true
        http_config:
          authorization:
            credentials: gfi_…
```

In Grafana, use the same URL in a Webhook contact point and paste the credentials into Optional
Webhook settings > Authorization Header - Credentials (the scheme stays `Bearer`).

The name `girafana-relay` resolves only inside the same compose project; when Alertmanager or
Grafana runs anywhere else, add `ports: ["8080:8080"]` to the relay's service and use that
machine's address. The credentials come from the seal key one way, so a leaked `alertmanager.yml`
lets someone post to your relay but not read your alerts.

| Variable | Default | |
| --- | --- | --- |
| `RELAY_FORWARD_TOKEN` | | the webhook token (`gfr_…`); setting it turns on forwarding mode |
| `RELAY_SEAL_KEY` | | the seal key (`gfk_…`) |
| `RELAY_UPSTREAM` | `https://relay.girafana.app` | the hosted relay |
| `RELAY_LISTEN` | `:8080` | |

The relay keeps no state, so it needs no volume. Don't publish its port to the internet anyway:
the credentials are all that stands between a request and a sealed alert on your devices.

### What each side sees

| | Your relay | `relay.girafana.app` | Apple | Your devices |
| --- | --- | --- | --- | --- |
| Alert names, labels, summaries | yes | no, only sealed text | no | yes |
| Your Grafana address and logins | no | no | no | yes |
| Server names as you named them in Girafana | no | no | no | yes |
| That an alert fired, when, and whether it is critical or resolved | yes | yes | yes | yes |
| Push tokens of your devices | no | yes | yes | |

### How the app trusts a sealed push

The seal is AES-256-GCM with a key the app made for the webhook and keeps in iCloud Keychain. It
both hides and authenticates the text: the app's notification extension shows the text only if
it opens with that key, so text that was changed, or sealed by anyone without the key, is shown
as an unverified alert instead. A sealed alert more than a day old is treated the same way, so an
old one replayed later doesn't pass for a new one; one that arrives more than ten minutes late
says when it was sent.

`relay.girafana.app` can't check what it can't read, so a sealed push leaves it passive and
silent, with a hint of how loud that device wants it (`girafana.level`: `critical`,
`time-sensitive` or `passive`). Only the extension, after opening the sealed text, makes it
louder: up to that hint, and never past what the sealed text says, so no Critical Alert unless
your relay said critical. A push it can't open stays quiet.

Once your relay has sent its first alert, `relay.girafana.app` refuses unsealed alerts for that
webhook (`403`), so the token alone cannot put readable text on your devices. To post directly
again, turn Instant Push off and on in the app for a new webhook.

What sealing cannot do: whoever runs `relay.girafana.app` (or Apple) can still send a push of its
own to a device it has a token for, without going through the extension. Sealing protects what
your alerts say, not whether a push arrives.

### The format

`POST /v1/sealed` with `Authorization: Bearer gfr_…` (or `POST /v1/sealed/{token}`):

```json
{"v": 1, "id": "…", "collapse": "…", "status": "firing", "critical": true, "sealed": "…"}
```

- `sealed`: base64 of a 12-byte nonce, the AES-256-GCM ciphertext and its 16-byte tag, with
  `girafana-sealed-v1` as additional data. At most 3000 characters, so the push fits in 4 KB.
- The encryption key is HMAC-SHA256(seal key, `girafana seal v1 encrypt`), where the seal key is
  the 32 bytes after `gfk_` (base64url).
- The plaintext is JSON: `{"v": 1, "t": <unix seconds>, "status", "title", "body", "critical",
  "count", "alerts": [names]}`.
- `id` and `collapse` are HMAC-SHA256 tags (key: HMAC-SHA256(seal key, `girafana seal v1 tag`)),
  32 hex characters. `id` is the same for every retry of one notification, so a device that already
  got it is skipped; `collapse` is the same for one alert group, so a later push replaces the
  earlier notification.

## API

Device endpoints take `Authorization: Bearer <deviceSecret>`.

| Method and path | Body | Returns |
| --- | --- | --- |
| `POST /v1/devices` | `{"token", "environment": "production"\|"development", "platform"}` | `201 {"deviceId", "deviceSecret"}` |
| `PUT /v1/devices/{id}` | `{"token", "environment"}` | `204`, after the APNs token changed |
| `DELETE /v1/devices/{id}` | | `204`, removes the device and webhooks nobody else uses |
| `GET /v1/devices/{id}/subscriptions` | | `{"subscriptions": [{"hookId", "ref", "label", "critical", "resolved", "lastAlertAt", "devices", "sealed"}], "pushReady"}`; `pushReady` is false after Apple rejected the device's token |
| `POST /v1/devices/{id}/subscriptions` | `{"ref", "label", "critical", "resolved"}` makes a webhook; add `"joinToken"` to join one, and `"webhookToken"` to restore it if the relay lost it; `"sealed": true` (the device saw the lock) locks a joined or restored webhook to sealed alerts, `"ownRelay": true` (the user chose their own relay) only a restored one: a webhook that exists is otherwise locked by the first sealed alert | `201 {"hookId", "webhookURL", "joinToken", …}` when made, `200 {"hookId", …}` when joined or updated; `403` past 50 webhooks per device |
| `DELETE /v1/devices/{id}/subscriptions/{hookId}` | | `204`; a webhook no device listens to answers `410` and is deleted after 30 days, unless a device joins it again |
| `POST /v1/devices/{id}/test` | `{"hookId"?, "critical"}` | `200 {"delivered": true}` |
| `POST /v1/webhook/{token}` or `POST /v1/webhook` with `Authorization: Bearer <token>` | Alertmanager or Grafana payload, or a [plain message](#plain-messages-in-the-ntfy-format) | `200 {"delivered", "skipped", "failed"}`, `400` when a message is invalid, `502` when Apple should be retried, `410` when no device can receive it, `403` once the webhook takes only sealed alerts |
| `POST /v1/sealed/{token}` or `POST /v1/sealed` with `Authorization: Bearer <token>` | a sealed alert from your own relay (see [The format](#the-format)) | as for `/v1/webhook` |

All devices of one person share a webhook: the app stores the URL and the join token in iCloud
Keychain, and each device joins with the join token. The webhook URL can only send alerts; it
cannot be used to receive them, so a leaked `alertmanager.yml` does not let anyone read your
alerts. When APNs reports a token as dead, the device keeps its webhooks for 30 days so a
reinstalled app can send a new token and carry on. Registering again with a token another device
already has replaces that device. In the same way, turning notifications off and on again in the
app keeps the webhook URL, so Alertmanager needs no change. Devices the relay has not heard from
and could not push to for 180 days are removed.

The webhook token is derived from the join token (`gfr_` + base64url of HMAC-SHA256(join token,
`girafana webhook token v1`)), and so is the webhook's id. A device that sends both tokens for a
webhook the relay doesn't know gets it back under the same URL and id. The URL alone can't do
that: no join token someone makes up leads to it, and the join token can't be worked out from it.

Rate limits: 10 registrations per address at once (20 per hour; IPv6 counts per /64), 120
webhook calls per minute per webhook, 120 device calls per minute, 10 test pushes per 10 minutes
per device. The nginx site adds per-address limits in front.

## Running

```sh
APNS_DRY_RUN=1 go run .          # pushes are logged, not sent
go test -race ./...
```

| Variable | Default | |
| --- | --- | --- |
| `RELAY_LISTEN` | `:8080` | |
| `RELAY_PUBLIC_URL` | `http://localhost:8080` | base of the webhook URLs the app shows |
| `RELAY_DATA` | `./data` (`/data` in Docker) | holds `relay.json` |
| `RELAY_TRUST_PROXY` | off | `1` behind nginx: rate limits use `X-Real-IP` |
| `APNS_KEY_FILE` or `APNS_KEY` | | the `.p8` key, as a file or its contents |
| `APNS_KEY_ID`, `APNS_TEAM_ID` | | from developer.apple.com > Keys |
| `APNS_TOPIC` | `app.girafana` | the app's bundle id |
| `APNS_DRY_RUN` | off | `1` to run without Apple |

An APNs key can push only to apps signed by its team, with the bundle ID set in `APNS_TOPIC`. So
which mode you run depends on your app:

- **The App Store app:** hosted mode needs Girafana's APNs key, so it runs only on
  `relay.girafana.app`. To run a relay yourself, use [forwarding mode](#running-your-own-relay).
- **Your own build:** run hosted mode with your own APNs key and your bundle ID as `APNS_TOPIC`.
  See [Build it yourself](https://github.com/girafana/girafana-app#build-it-yourself).

The image is published so you can check exactly what runs on `relay.girafana.app`.

## Deploying

`relay.girafana.app` runs in `/opt/girafana-relay` on its server.
`deploy/` has its Compose file, nginx sites and Certbot hook. Every release:

```sh
RELAY_HOST=root@your-server deploy/deploy.sh    # copies the source, rebuilds, restarts and checks /healthz
```

The first time, after an A record for `relay.girafana.app` points at the server, on the server
in `/opt/girafana-relay` (without the key yet, skip the first two lines and set `APNS_DRY_RUN=1` in
`deploy/.env.relay`; adding the key later is those two lines, removing `APNS_DRY_RUN` and
`docker compose -f deploy/compose.yml up -d`):

```sh
mkdir -p secrets && cp AuthKey_XXXXXXXXXX.p8 secrets/AuthKey.p8
chown 65532:65532 secrets/AuthKey.p8 && chmod 400 secrets/AuthKey.p8   # the container's user
cp deploy/.env.relay.example deploy/.env.relay && chmod 600 deploy/.env.relay   # fill in APNS_KEY_ID
cp deploy/nginx-relay-http.conf /etc/nginx/sites-available/girafana-relay
ln -s /etc/nginx/sites-available/girafana-relay /etc/nginx/sites-enabled/girafana-relay
nginx -t && systemctl reload nginx
certbot certonly --webroot -w /var/www/letsencrypt -d relay.girafana.app
cp deploy/nginx-relay.conf /etc/nginx/sites-available/girafana-relay
cp deploy/renew-relay-certificate.sh /etc/letsencrypt/renewal-hooks/deploy/
nginx -t && systemctl reload nginx
docker compose -f deploy/compose.yml up -d --build --wait
```

nginx keeps no access log for this site, because webhook URLs carry their secret in the path.

## License

[MIT](LICENSE).

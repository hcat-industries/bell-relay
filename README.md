# Bell Relay

Bell Relay is a fork of [Talkalot](../talkalot) for Bell. It adds the Bell extension on top of the Talkalot base protocol.

Status: Phase 3. Relay server works. Zero dependencies: Node.js 20 or newer.

## What it does

- **Prekey bundles:** stores signed bundles and hands out the one-time prekey once.
- **Mailboxes:** queues encrypted envelopes for offline users (chat messages, handshake inits, voice call offers and answers). It never sees plaintext.
- **Moments:** stores sealed Moment records. Records expire on their own.
- **Voice:** the Relay carries only the small call signaling envelopes. Voice audio goes peer to peer and never touches the Relay.

Default Relay name: **`Main.bell`**. A self-hosted Relay can use another name, for example `chat.bell.server`.

## Self-host

### Docker (one command)

```bash
docker compose up -d --build
```

The Relay is then at `http://127.0.0.1:8787`. Data is kept in the `bell-relay-data` volume.

Set your own Relay name in `docker-compose.yml`:

```yaml
environment:
  BELL_RELAY_NAME: "chat.bell.server"
```

### Plain Node.js

```bash
npm start
```

Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `BELL_RELAY_HOST` | `127.0.0.1` | Address to listen on |
| `BELL_RELAY_PORT` | `8787` | Port |
| `BELL_RELAY_NAME` | `Main.bell` | Relay name |
| `BELL_RELAY_DATA_DIR` | `./data` | Where the state file lives |

## API

| Method | Path | Job |
| --- | --- | --- |
| GET | `/` or `/v1/info` | Relay name, protocol, features, limits |
| POST | `/v1/users/:userId/bundle` | Publish a signed prekey bundle |
| GET | `/v1/users/:userId/bundle` | Fetch a bundle (one-time prekey is handed out once) |
| POST | `/v1/mailboxes/:userId` | Queue one encrypted envelope |
| GET | `/v1/mailboxes/:userId` | List queued envelopes |
| DELETE | `/v1/mailboxes/:userId/:envelopeId` | Remove one envelope after it is handled |
| POST | `/v1/moments` | Publish a sealed Moment |
| GET | `/v1/moments/:id` | Fetch one active Moment |
| GET | `/v1/moments?author=:userId` | List active Moments of an author |

Spec: `../talkalot/docs/protocol.md` (sections 8, 9, 10).

## Test

```bash
npm test
```

## Naming rules

| Name | Meaning |
| --- | --- |
| `Main.bell` | Main Bell One Relay. Default entry point. |
| `name.bell` | Public Bell name, for example `gabriel.bell`. |
| `*.bell.server` | Relay address, for example `chat.bell.server`. |

Admin-only `.hcat.bell` names are removed.

## Limits and notes

- Body limit 1 MB, 500 envelopes per mailbox, 30 day mailbox TTL, 7 day max Moment lifetime.
- The Relay checks the shape of data, not crypto signatures. Clients verify signatures.
- A mailbox is named by the recipient user id, so a Relay can see mailbox use and envelope sizes. Phase 6 adds P2P delivery to cut that down.
- Not audited yet.

## Cloud (Freebuff Sites)

The same Relay runs as a Cloudflare Worker + D1 in `src/worker.mjs`.
It serves `/v1` and the web app from one origin. The default site is `Main.bell`.

Deploy manifest: `../freebuff-site.json`. See `../SITE.md`.

## License

MIT

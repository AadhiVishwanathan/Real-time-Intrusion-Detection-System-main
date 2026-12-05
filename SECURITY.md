# Security

## Report a vulnerability

Use **Report a vulnerability** on the repository's Security tab (GitHub private reporting). Please do not open a public issue for a security problem.

## Scope

The detection engine in `packages/core/`, the API and live sensor in `apps/api/`, the dashboard and in-browser demo in `apps/web/`, and the `Dockerfile` and `vercel.json`. Only the latest commit on `main` is supported.

## Threat model

PacketEye reads untrusted network data, so the parser is the main attack surface, followed by the API that exposes what it finds.

| Asset | Who might attack it | How | Defence |
| --- | --- | --- | --- |
| The sensor process | Whoever can put packets on the monitored network, or hand over a capture file | Malformed headers, truncated frames, fragments, packet floods meant to crash or exhaust memory | `pcap.ts` and `flows.ts` reject impossible IPv4 and TCP header lengths, skip later IP fragments, and cap the flow table by evicting the oldest flows under a spoofed-source flood; `hardening.test.ts` covers each case |
| The host running capture | Anyone who can set the interface name | Command injection through `CAPTURE_INTERFACE` | `tcpdump` is started with an argument list, never a shell, and the interface comes only from the server's own environment |
| The API | Anyone who can reach it | Guessing the admin token, spoofing the client address to dodge limits | Token comparison in constant time; `X-Forwarded-For` is trusted only when `TRUST_PROXY` is set; 600 requests a minute per address; 1 MB JSON bodies; every input checked with zod; errors above 500 return a generic message |
| Uploaded captures | A user uploading a hostile file | Oversized or malformed pcap | One file, 50 MB at most, parsed as a stream; in the demo the file is analysed in the browser and never uploaded |
| The ruleset | Anyone who can replace rules | A rule that crashes or slows detection | Rules are compiled before they are accepted; a bad rule returns 400 with its line number and the old ruleset stays |
| Shared incident reports | A hostile link | Script in a report | The report lives in the link's `#fragment`, which never reaches a server, and is decoded by a strict codec in `report-codec.ts`; the page does not render it as HTML |
| Telegram credentials | Anyone reading the repository | Leaked bot token | The token and chat id come only from environment variables; none are in the repository |

## What this does not protect against

- An attacker who can see or change the network and knows how the detectors work. Slowed or blended attacks can slip under the thresholds (the What-if lab shows this on purpose).
- Encrypted payloads. PacketEye reads headers and TLS handshake fingerprints, not content.
- Running the API without `ADMIN_TOKEN`. With no token set, the routes that launch attacks, change the live mode, the thresholds and the rules are open. Alert triage (`PATCH /api/alerts/:id`) and the WebSocket feed are never behind the token, so keep the API on a trusted network or behind your own authentication.
- A compromised host, or a user who already has `CAP_NET_RAW` on it.

## Known limits

- The measured detection rates come from simulated traffic with known attacks, not from a real network. Real networks will differ.
- Capture mode needs Linux, `tcpdump` and raw-socket permission. It keeps only 256 bytes of each packet.
- Alerts are stored in a local SQLite file with no encryption, and contain addresses seen on the wire.
- The attack simulator generates packets inside the app and never sends traffic anywhere.
- Only monitor networks you own or are authorised to monitor.

## Dependencies

GitHub Dependabot alerts are on and none are open. The lockfile is committed.

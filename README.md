# Signal Check

A local DNS reachability tester. Point it at a list of DNS resolvers and a target domain (YouTube, or anything else), and it tells you — per resolver — whether it actually resolves, whether the resolved IP is reachable from *your* network, how much packet loss and latency it has, and whether it genuinely serves that domain's content. Results are ranked best to worst, exportable in one click.

Built for a specific, real situation: in places where the default DNS server returns a broken or censored answer for a domain, switching to a different resolver is sometimes enough to reach that service again — no VPN or proxy required. This tool tells you *which* resolver(s) on your list will actually get you there, before you commit to one.

📡 Updates and related tools: [**@MicroLab_SecZero**](https://t.me/MicroLab_SecZero) on Telegram

---

## Why it runs locally, not as a hosted site

The test has to run on your device, over your real connection, or it measures the wrong thing. If this were a typical hosted web app, you'd be testing connectivity from someone else's server, not from your own ISP — which tells you nothing about whether *you* can reach the service.

So this is a single Python script with **zero external dependencies**. Run it, and it starts a tiny local web server plus a browser UI, and every test — DNS query, ICMP ping, TLS handshake — is executed by the Python process on your machine, over your real network connection. Nothing is sent to any third party.

## What it actually tests

- **Resolution** — a genuine DNS query built and sent by hand (UDP, RFC 1035 wire format), with an automatic TCP retry (RFC 7766) if the answer is truncated or UDP gets filtered. Works against any DNS server, not just ones that support DNS-over-HTTPS.
- **Ping** — real ICMP via your OS's own `ping` command. Actual packet loss, actual round-trip time — not an approximation.
- **Content check** — connects to the resolved IP directly, but presents the *real* target hostname as the TLS SNI and HTTP `Host` header (the same trick `curl --resolve` uses). A valid certificate plus a 2xx/3xx response confirms the IP genuinely serves that domain — not a block page, sinkhole, or unrelated host.

## Features

- Ranked results (0–100 score, Excellent / Good / Poor / Blocked) combining resolution, ping loss, latency, and content validity
- **Three ways to feed it DNS servers:**
  - **Manual list** — paste any IPs, `ip:port`, or hostnames
  - **Provider ranges** — 29 Iranian ISP/infrastructure CIDR blocks (657 ranges) built in. Pick one or more providers, expand any of them to select individual ranges (all selected by default), use **Select all** / **Clear all**, drag to set scan priority for sequential order or let it sample randomly, and cap the total IPs scanned so it never runs away
  - **Public DNS** — 17 well-known resolvers (Cloudflare, Google, Quad9, AdGuard, NextDNS, and more), each with a short label (privacy-focused, ad-blocking, family filter, etc.)
- **Stress test mode** — repeats the full test across multiple stages with a delay in between, and reports a stability score, so you can catch a resolver that works once and then drops
- **Pause / resume** mid-scan
- A live scan-status readout (IPs scanned / left, tests done / left) and an inline chart under the Run button that fills in as results stream in
- English / فارسی UI with full RTL support — first run asks your language, then reminds you to turn off any VPN/proxy/custom DNS before testing, then asks which of the 22 real Iranian ISPs/mobile carriers (MCI, Irancell, Rightel, Shatel, Asiatech, and more, including MVNOs) you're on, so results and the snapshot are labeled correctly
- Hover-to-copy chips for both DNS servers and resolved IPs
- One-click **Copy DNS servers**, **Copy results**, CSV export, JSON export
- **Snapshot Result** — renders a shareable PNG of your top 10 DNS servers with score bars, a mini overview chart, your operator, and your Telegram handle
- Filter by domain or status (working only / excellent only / top 10)
- Compact results table that fits on screen with no horizontal scrolling on desktop, and scrolls normally on mobile

## Quick start

Requires Python 3.7+ and nothing else — no `pip install`.

```bash
python3 scanner.py
```

This opens `http://127.0.0.1:8765` in your browser automatically.

Options:

```bash
python3 scanner.py --port 9000     # use a different local port
python3 scanner.py --no-browser    # don't auto-open a browser tab
```

A `ping` binary is required for packet loss / latency numbers. It ships by default on Windows, macOS, and virtually every Linux distribution. If it's missing, the tool still runs — you'll just see those two columns as unavailable.

## Using it

1. First run: pick English or فارسی, confirm you've turned off any VPN/proxy/custom DNS, and tell it which network operator you're actually on.
2. Choose a DNS source — paste your own list, pick provider ranges to scan, or pick from the public DNS list (or run each separately and compare).
3. Enter one or more target domains (e.g. `youtube.com`, `googlevideo.com` — testing more than one checks the whole delivery chain, not just the front page).
4. Pick **Normal test** or **Stress test** (multiple stages over time).
5. Click **Run signal check** — watch the live scan status and chart, pause/resume anytime.
6. Filter, sort by any column, then **Snapshot Result**, **Copy results**, or export CSV/JSON.

## Scoring

| Component | Points | Basis |
|---|---|---|
| Resolved at all | 20 | Did the DNS server return an A record within timeout |
| Ping | 25 | `(1 − packet loss) × 25` |
| Latency | 15 | Curve on average ping — faster scores higher |
| Content check | 40 | Valid cert + real response for the target hostname at that IP |

Stress test mode averages the score across stages and penalizes inconsistency, so a resolver that only works some of the time scores lower than one that works reliably.

## Privacy

Everything runs on `127.0.0.1`. No analytics, no external calls except the DNS servers and IPs you explicitly list or select, no data collection of any kind. Your language and operator choice are remembered locally in your browser (`localStorage`) so you're not asked again next time.

## License

MIT — feel free to fork, modify, and redistribute. Attribution appreciated but not required.

## Credits

Built by [**@MicroLab_SecZero**](https://t.me/MicroLab_SecZero). Issues and pull requests welcome.

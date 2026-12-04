# Domain Watcher

Watches a list of domain names and sends a Telegram message when one becomes
available to register. Standard-library Python 3 only, no dependencies.

## Configuration (`config.json`)

```json
{
  "domains": ["example.com", "example.net", "myproject.org", "mybrand.de"],
  "check_interval": 300,
  "register_url": "https://www.namecheap.com/domains/registration/results/?domain={domain}",
  "telegram_bot_token": "...",
  "telegram_chat_id": "..."
}
```

| Key | Required | Description |
|---|---|---|
| `domains` | yes | Domains to monitor. Case-insensitive; internationalised names (`bücher.de`) are converted automatically. Invalid or duplicate entries are logged and skipped. |
| `check_interval` | no | Seconds between cycles (default 300, minimum 60). Only used in continuous mode. |
| `register_url` | no | Link put in the notification; `{domain}` is replaced. Defaults to a Namecheap search. |
| `telegram_bot_token`, `telegram_chat_id` | yes | Your existing bot credentials. Keep this file private. |

`config.json` is re-read every cycle, so edits apply without a restart.

## Running

```
python3 domain_watcher.py          # continuous, every check_interval seconds
python3 domain_watcher.py --once   # single cycle, then exit
```

`.github/workflows/watcher.yml` runs `--once` every 15 minutes on GitHub Actions
and commits `state.json` back. In that mode the Actions schedule, not
`check_interval`, sets the frequency.

## How it works

- `domain_lookup.py` – returns `available`, `registered` or `unknown` per domain.
  RDAP is tried first (server found via the IANA bootstrap), then WHOIS for TLDs
  without RDAP (e.g. `.de`, `.io`). Only an explicit "not found" answer counts as
  available; timeouts, rate limits, errors and unrecognised replies are `unknown`
  and never trigger a notification. Requests have timeouts, retries with
  backoff, and a minimum delay per server. New providers can be added to
  `PROVIDERS` in that file.
- `domain_watcher.py` – config validation, the check loop, Telegram, and state.
- `state.json` – per-domain `notified` flag. A domain notifies once while it
  stays available; when it is seen registered again the flag resets, so a later
  release notifies again. If Telegram fails the flag stays unset and the next
  cycle retries.

WHOIS reply formats vary by registry; if a TLD reports `unknown` persistently,
check the logs and extend the patterns in `domain_lookup.py`.

#!/usr/bin/env python3
"""Domain availability monitor: checks domains from config.json and sends a
Telegram message when one becomes available to register.

Usage:
  python3 domain_watcher.py          # run continuously, every check_interval seconds
  python3 domain_watcher.py --once   # one cycle, then exit (cron / GitHub Actions)

Standard library only. Lookup logic is in domain_lookup.py."""

import json
import logging
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import domain_lookup as lookup

HERE = Path(__file__).resolve().parent
CONFIG_FILE = HERE / "config.json"
STATE_FILE = HERE / "state.json"

DEFAULT_INTERVAL = 300
MIN_INTERVAL = 60
DEFAULT_REGISTER_URL = "https://www.namecheap.com/domains/registration/results/?domain={domain}"

log = logging.getLogger("domain_watcher")

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"^(?:{LABEL}\.)+[a-z][a-z0-9-]{{0,61}}[a-z0-9]$")


# ---------------------------------------------------------------- config

def normalize_domain(raw):
    """Return lowercase ASCII (punycode) domain, or None if invalid."""
    if not isinstance(raw, str):
        return None
    d = raw.strip().lower().rstrip(".")
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return d if len(d) <= 253 and DOMAIN_RE.match(d) else None


def load_config():
    """Read and validate config.json. Raises ValueError on unusable config;
    invalid individual domains are skipped with a warning."""
    try:
        cfg = json.loads(CONFIG_FILE.read_text())
    except (OSError, ValueError) as e:
        raise ValueError(f"cannot read {CONFIG_FILE.name}: {e}")
    if not isinstance(cfg, dict):
        raise ValueError("config.json must contain a JSON object")

    # Environment variables (GitHub secrets) take precedence over config.json.
    for key in ("telegram_bot_token", "telegram_chat_id"):
        cfg[key] = os.environ.get(key.upper()) or cfg.get(key)
        if not cfg[key]:
            raise ValueError(f"missing {key.upper()} (env var) / '{key}' (config.json)")

    ignored = {normalize_domain(r) for r in cfg.get("ignore", [])} - {None}
    domains, seen = [], set()
    raw_list = cfg.get("domains")
    if not isinstance(raw_list, list):
        raise ValueError("config.json 'domains' must be a list")
    for raw in raw_list:
        d = normalize_domain(raw)
        if d is None:
            log.warning("ignoring invalid domain in config: %r", raw)
        elif d in ignored:
            log.info("ignoring %s (listed in 'ignore')", d)
        elif d in seen:
            log.warning("ignoring duplicate domain in config: %s", d)
        else:
            seen.add(d)
            domains.append(d)
    if not domains:
        raise ValueError("config.json has no valid domains")

    interval = cfg.get("check_interval", DEFAULT_INTERVAL)
    if isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval <= 0:
        log.warning("invalid check_interval %r; using %ds", interval, DEFAULT_INTERVAL)
        interval = DEFAULT_INTERVAL
    elif interval < MIN_INTERVAL:
        log.warning("check_interval %s is below the minimum; using %ds", interval, MIN_INTERVAL)
        interval = MIN_INTERVAL

    register_url = cfg.get("register_url", DEFAULT_REGISTER_URL)
    if not isinstance(register_url, str) or "{domain}" not in register_url:
        log.warning("register_url must contain {domain}; using default")
        register_url = DEFAULT_REGISTER_URL

    return {
        "domains": domains,
        "check_interval": interval,
        "register_url": register_url,
        "telegram_bot_token": cfg["telegram_bot_token"],
        "telegram_chat_id": cfg["telegram_chat_id"],
    }


# ---------------------------------------------------------------- state

def load_state():
    """state.json: {domain: {"notified": bool}}. A damaged file resets to empty."""
    try:
        data = json.loads(STATE_FILE.read_text())
        if isinstance(data, dict):
            return data
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        log.warning("state file unreadable (%s); starting fresh", e)
    return {}


def save_state(state):
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True))
    tmp.replace(STATE_FILE)


# ---------------------------------------------------------------- telegram

def telegram(cfg, text):
    url = f"https://api.telegram.org/bot{cfg['telegram_bot_token']}/sendMessage"
    body = urllib.parse.urlencode({
        "chat_id": cfg["telegram_chat_id"],
        "text": text,
        "disable_web_page_preview": "true",
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=30) as resp:
        if not json.loads(resp.read().decode()).get("ok"):
            raise RuntimeError("Telegram API returned ok=false")


def notify_available(cfg, domain):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    telegram(cfg, (
        "🟢 Domain available!\n\n"
        f"Domain: {domain}\n"
        "Status: Available\n"
        f"Detected: {now}\n\n"
        f"Check and register: {cfg['register_url'].format(domain=domain)}"
    ))


# ---------------------------------------------------------------- monitoring

def run_cycle(cfg, state):
    """Check every domain once. Returns True if state changed."""
    log.info("cycle start: %d domain(s)", len(cfg["domains"]))
    counts = {lookup.AVAILABLE: 0, lookup.REGISTERED: 0, lookup.UNKNOWN: 0}
    changed = False

    for domain in cfg["domains"]:
        log.info("checking %s", domain)
        result = lookup.check_domain(domain)
        counts[result.status] += 1
        entry = state.setdefault(domain, {"notified": False})

        if result.status == lookup.REGISTERED:
            log.info("%s: registered (%s)", domain, result.provider)
            if entry["notified"]:  # taken again -> re-arm for the next time it frees up
                entry["notified"] = False
                changed = True
        elif result.status == lookup.AVAILABLE:
            log.info("%s: AVAILABLE (%s: %s)", domain, result.provider, result.detail)
            if entry["notified"]:
                log.info("%s: already notified, skipping", domain)
                continue
            try:
                notify_available(cfg, domain)
            except Exception as e:  # leave notified=False so the next cycle retries
                log.error("%s: Telegram notification FAILED: %s", domain, _scrub(e, cfg))
                continue
            log.info("%s: Telegram notification sent", domain)
            entry["notified"] = True
            changed = True
        else:
            # Unknown never changes state: it is neither available nor registered.
            log.warning("%s: status unknown - %s", domain, result.detail)

    log.info("cycle complete: %d available, %d registered, %d unknown",
             counts[lookup.AVAILABLE], counts[lookup.REGISTERED], counts[lookup.UNKNOWN])
    return changed


def _scrub(err, cfg):
    """Keep the bot token out of logs (it appears in Telegram request URLs)."""
    return str(err).replace(cfg["telegram_bot_token"], "<token>")


def main():
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(message)s")
    once = "--once" in sys.argv[1:]
    state = load_state()

    while True:
        try:
            cfg = load_config()  # re-read each cycle so edits apply without restart
        except ValueError as e:
            log.error("configuration error: %s", e)
            if once:
                return 1
            time.sleep(DEFAULT_INTERVAL)
            continue

        try:
            if run_cycle(cfg, state):
                save_state(state)
        except Exception:
            log.exception("unexpected error during cycle")
            if once:
                return 1

        if once:
            return 0
        log.info("sleeping %ss", cfg["check_interval"])
        time.sleep(cfg["check_interval"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log.info("stopped")

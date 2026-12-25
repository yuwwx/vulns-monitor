#!/usr/bin/env python3
"""vulns-monitor: poll cve.now feeds and push new items to Telegram.

Runs on a fixed interval (configurable), keeps a state file so restarts do not
re-send everything, and only forwards items whose date is on/after start_date.
"""

import argparse
import html
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(BASE_DIR, "config.json")
DEFAULT_STATE = os.path.join(BASE_DIR, "state.json")

MAX_SUMMARY = 1200
TELEGRAM_LIMIT = 4096


def load_env(path):
    """Load simple KEY=VALUE lines from a .env file into os.environ.

    Real environment variables win; .env only fills in what is missing.
    """
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            os.environ.setdefault(key, value)


def log(msg):
    print("[%s] %s" % (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), msg), flush=True)


def seconds_until_next(interval_sec):
    """Seconds until the next clock-aligned boundary of interval_sec.

    Aligns to the epoch grid, so a 3600s interval fires at the top of every
    hour (07:00, 08:00, ...). Always returns at least 1.
    """
    now = time.time()
    nxt = (int(now // interval_sec) + 1) * interval_sec
    return max(1, int(nxt - now))


def parse_iso(value):
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_config(path):
    if not os.path.exists(path):
        log("config not found: %s (copy config.example.json)" % path)
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_state(path):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (ValueError, OSError) as exc:
            log("state unreadable (%s), starting fresh" % exc)
    return {"sent": {}, "last_run": None}


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def http_get_json(url, api_key=None, timeout=30):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    if api_key:
        req.add_header("Authorization", "Bearer %s" % api_key)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_url(feed, limit):
    url = feed["url"]
    if not limit:
        return url
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    if not any(k == "limit" for k, _ in query):
        query.append(("limit", str(limit)))
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


def normalize_item(raw, feed):
    kind = feed.get("format", "jsonfeed")
    if kind == "jsonfeed":
        item_id = raw.get("id")
        title = raw.get("title") or item_id
        url = raw.get("url") or raw.get("external_url")
        date = parse_iso(raw.get("date_modified") or raw.get("date_published"))
        summary = raw.get("content_text") or raw.get("summary") or ""
    else:  # cve_now_list
        item_id = raw.get("id")
        title = raw.get("title") or item_id
        url = raw.get("url")
        date = parse_iso(raw.get("date") or raw.get("firstSeenAt"))
        bits = []
        if raw.get("severity"):
            bits.append("severity: %s" % raw["severity"])
        if raw.get("confidence"):
            bits.append("confidence: %s" % raw["confidence"])
        if raw.get("vendor"):
            bits.append("vendor: %s" % raw["vendor"])
        if raw.get("cveIds"):
            bits.append("CVE: %s" % ", ".join(raw["cveIds"]))
        summary = "\n".join(bits)
    if not item_id:
        return None
    return {
        "id": str(item_id),
        "source": feed.get("label") or feed.get("name") or feed.get("key") or "",
        "title": title,
        "url": url or "",
        "date": date,
        "summary": summary.strip(),
    }


def fetch_feed(feed, api_key, limit):
    url = build_url(feed, limit)
    data = http_get_json(url, api_key=api_key)
    raw_items = data.get("items") or []
    items = []
    for raw in raw_items:
        norm = normalize_item(raw, feed)
        if norm:
            items.append(norm)
    return items


def build_message(item):
    title = "<b>%s</b>" % html.escape(item["title"] or item["id"])
    if item.get("source"):
        title = "<b>[%s]</b> %s" % (html.escape(item["source"]), title)
    lines = [title]
    if item["summary"]:
        summary = item["summary"]
        if len(summary) > MAX_SUMMARY:
            summary = summary[:MAX_SUMMARY].rstrip() + "..."
        lines.append("")
        lines.append(html.escape(summary))
    if item["date"]:
        lines.append("")
        lines.append(html.escape(item["date"].strftime("%Y-%m-%d %H:%M UTC")))
    if item["url"]:
        lines.append(html.escape(item["url"]))
    text = "\n".join(lines)
    if len(text) > TELEGRAM_LIMIT:
        text = text[: TELEGRAM_LIMIT - 3] + "..."
    return text


BATCH_SEP = "\n\n\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\n\n"


def build_batch_message(items):
    """Join several items into one message, splitting on the 4096-char limit."""
    blocks = [build_message(it) for it in items]
    messages = []
    current = ""
    for block in blocks:
        if current and len(current) + len(BATCH_SEP) + len(block) > TELEGRAM_LIMIT:
            messages.append(current)
            current = block
        elif current:
            current = current + BATCH_SEP + block
        else:
            current = block
    if current:
        messages.append(current)
    return messages


def _post_telegram(token, chat_id, text):
    url = "https://api.telegram.org/bot%s/sendMessage" % token
    payload = urllib.parse.urlencode(
        {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": "true",
        }
    ).encode("utf-8")
    req = urllib.request.Request(url, data=payload)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def send_telegram(token, chat_id, text, max_retries=3):
    """Send one message, honouring Telegram's 429 retry_after backoff."""
    for attempt in range(max_retries + 1):
        try:
            body = _post_telegram(token, chat_id, text)
            if body.get("ok"):
                return True
            params = body.get("parameters") or {}
            retry_after = params.get("retry_after")
            log("telegram rejected message: %s" % body.get("description"))
            if retry_after is not None and attempt < max_retries:
                log("rate limited, sleeping %ss" % retry_after)
                time.sleep(int(retry_after) + 1)
                continue
            return False
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            retry_after = None
            try:
                retry_after = (json.loads(raw).get("parameters") or {}).get("retry_after")
            except ValueError:
                pass
            if retry_after is None and exc.headers.get("Retry-After"):
                retry_after = exc.headers.get("Retry-After")
            log("telegram HTTP %s: %s" % (exc.code, raw))
            if exc.code == 429 and attempt < max_retries:
                wait = int(retry_after) + 1 if retry_after is not None else 5 * (attempt + 1)
                log("rate limited, sleeping %ss" % wait)
                time.sleep(wait)
                continue
            return False
        except urllib.error.URLError as exc:
            log("telegram connection error: %s" % exc.reason)
            if attempt < max_retries:
                time.sleep(5 * (attempt + 1))
                continue
            return False
    return False


def run_once(config, state, state_path, dry_run=False):
    start_date = parse_iso(config.get("start_date"))
    api_key = config.get("cve_now_api_key") or None
    telegram = config.get("telegram") or {}
    token = os.environ.get("TELEGRAM_BOT_TOKEN") or telegram.get("bot_token")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID") or telegram.get("chat_id")
    if not dry_run and not (token and chat_id):
        log("telegram bot_token/chat_id not configured; set them in config.json (use --dry-run to preview)")
        return
    limit = config.get("per_feed_limit", 200)
    batch_items = max(1, int(telegram.get("batch_items", 1)))
    send_delay = float(telegram.get("send_delay_seconds", 1.0))
    sent_buckets = state.setdefault("sent", {})

    for feed in config.get("feeds", []):
        key = feed.get("key") or feed.get("name") or feed["url"]
        seen = set(sent_buckets.get(key, []))
        try:
            items = fetch_feed(feed, api_key, limit)
        except urllib.error.HTTPError as exc:
            log("feed '%s' HTTP %s: %s" % (key, exc.code, exc.reason))
            continue
        except (urllib.error.URLError, ValueError, OSError) as exc:
            log("feed '%s' failed: %s" % (key, exc))
            continue

        fresh = []
        for item in items:
            if item["id"] in seen:
                continue
            if start_date and (item["date"] is None or item["date"] < start_date):
                continue
            fresh.append(item)
        fresh.sort(key=lambda it: it["date"] or datetime.min.replace(tzinfo=timezone.utc))

        log("feed '%s': %d items, %d new" % (key, len(items), len(fresh)))
        for start in range(0, len(fresh), batch_items):
            chunk = fresh[start:start + batch_items]
            if dry_run:
                for item in chunk:
                    log("DRY-RUN [%s] %s" % (key, item["id"]))
                    print(build_message(item))
                    print("-" * 40)
                continue
            messages = build_batch_message(chunk)
            ok = True
            for text in messages:
                if not send_telegram(token, chat_id, text):
                    ok = False
                    break
                time.sleep(send_delay)
            if not ok:
                log("stopping '%s': send failed, will retry next run" % key)
                break
            for item in chunk:
                seen.add(item["id"])
            sent_buckets[key] = sorted(seen)
            save_state(state_path, state)

        if not dry_run:
            sent_buckets[key] = sorted(seen)

    if dry_run:
        return
    state["last_run"] = datetime.now(timezone.utc).isoformat()
    save_state(state_path, state)


def main():
    parser = argparse.ArgumentParser(description="Push new cve.now feed items to Telegram.")
    parser.add_argument("-c", "--config", default=DEFAULT_CONFIG)
    parser.add_argument("-s", "--state", default=None)
    parser.add_argument("--once", action="store_true", help="run a single poll and exit")
    parser.add_argument("--dry-run", action="store_true", help="print messages, send nothing")
    args = parser.parse_args()

    config = load_config(args.config)
    state_path = args.state or config.get("state_file") or DEFAULT_STATE
    if not os.path.isabs(state_path):
        state_path = os.path.join(BASE_DIR, state_path)
    state = load_state(state_path)

    interval = int(config.get("interval_minutes", 60)) * 60
    align = config.get("align_to_clock", True)

    if args.once or args.dry_run:
        run_once(config, state, state_path, dry_run=args.dry_run)
        return

    log("starting loop, interval %d min, clock-aligned=%s" % (interval // 60, align))
    while True:
        run_once(config, state, state_path)
        if align:
            wait = seconds_until_next(interval)
        else:
            wait = interval
        log("next run in %d min" % (wait // 60))
        time.sleep(wait)


if __name__ == "__main__":
    load_env(os.path.join(BASE_DIR, ".env"))
    main()

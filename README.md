# vulns-monitor

Polls cve.now feeds on a schedule and pushes **new** items to Telegram.
Only the stdlib is used (Python 3.8+), no dependencies.

## What it does

- Reads the feeds listed in `config.json` (default: CISA KEV + early warnings).
- On every run, keeps only items whose date is on/after `start_date` and that
  were not already sent.
- Sends them to Telegram, oldest first, and records the sent ids in `state.json`
  so a restart never re-sends the whole backlog.
- Runs forever as a service and fires on the clock (07:00, 08:00, ...).

## Setup

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy the token.
2. Get your chat id: send the bot a message, then open
   `https://api.telegram.org/bot<TOKEN>/getUpdates` and read `result[].message.chat.id`
   (for a channel/group, add the bot and use the negative id).
3. Put the token and chat id in `.env` (not in the repo):

   ```sh
   cp .env.example .env
   # edit .env
   ```

4. Copy the example config:

   ```sh
   cp config.example.json config.json
   ```

   ```json
   {
     "interval_minutes": 60,
     "align_to_clock": true,
     "start_date": "2026-12-01T00:00:00Z",
     "cve_now_api_key": "",
     "per_feed_limit": 200,
     "state_file": "state.json",
     "telegram": { "bot_token": "", "chat_id": "" },
     "feeds": [
       { "key": "kev", "name": "CISA KEV", "url": "https://cve.now/feed?kev=true&format=json", "format": "jsonfeed" },
       { "key": "early-warnings", "name": "Early warnings", "url": "https://cve.now/api/v1/early-warnings", "format": "cve_now_list" }
     ]
   }
   ```

### Config fields

| field | meaning |
| --- | --- |
| `interval_minutes` | how often to poll (default 60) |
| `align_to_clock` | if true, sleep until the next clock boundary so runs land on 07:00, 08:00, ... |
| `start_date` | only send items dated on/after this ISO-8601 time. Leave the earliest date you care about so the first run does not flood the chat |
| `cve_now_api_key` | optional free key from https://cve.now/settings (raises rate limits, reaches further back) |
| `per_feed_limit` | items fetched per feed per run (1–200) |
| `state_file` | where sent ids are stored (relative to this folder) |
| `telegram` | optional fallback for `bot_token` + `chat_id`; the env vars win |
| `telegram.send_delay_seconds` | pause between messages to the same chat (default 1.0) |
| `telegram.batch_items` | items per Telegram message; raise it to cut the number of messages on a big first run (default 1) |
| `feeds[].key` | state bucket name, keep it stable |
| `feeds[].label` | source tag shown at the start of each message, e.g. `KEV` or `Early warning` (falls back to `name`/`key`) |
| `feeds[].format` | `jsonfeed` (`/feed?format=json`) or `cve_now_list` (`/api/v1/...` lists) |

### Secrets via environment

`TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are read from the environment and
override the values in `config.json`. A local `.env` file is loaded
automatically for manual runs; the systemd unit loads it via `EnvironmentFile`.

## Run

```sh
# preview without sending and without touching state
python3 bot.py --dry-run

# one poll then exit (for cron)
python3 bot.py --once

# long-running loop (service mode)
python3 bot.py
```

## Linux service (systemd)

Runs the loop in the background, restarts on failure, polls once an hour on the
hour.

```sh
# on the server, as root
sudo useradd --system --home /opt/vulns-monitor --shell /usr/sbin/nologin vulns
sudo mkdir -p /opt/vulns-monitor
sudo cp bot.py config.json .env /opt/vulns-monitor/
sudo chown -R vulns:vulns /opt/vulns-monitor

sudo cp vulns-monitor.service /etc/systemd/system/vulns-monitor.service
# adjust paths/User in the unit if you installed elsewhere
sudo systemctl daemon-reload
sudo systemctl enable --now vulns-monitor

systemctl status vulns-monitor
journalctl -u vulns-monitor -f
```

`config.json` and `.env` must be readable by the service user; `state.json` is
written next to the script.

## Schedule with cron (alternative to the service)

```cron
0 * * * * cd /opt/vulns-monitor && /usr/bin/python3 bot.py --once >> bot.log 2>&1
```

## Telegram rate limits

Telegram caps a bot at roughly 30 messages/second overall and about 1
message/second to one chat (fewer to groups). A burst on the first run, or a
backlog, can trip this; Telegram then answers `429` with `retry_after`.

The sender handles this:

- `send_delay_seconds` (default 1.0) keeps the per-chat rate under the limit.
- `batch_items` groups several items into one message (split automatically at
  the 4096-character limit) to reduce the message count.
- On `429` it reads `retry_after` and sleeps that long, retrying up to 3 times;
  other errors back off exponentially. Only items whose message actually sent
  are recorded as sent, so nothing is lost.

## Notes

- `state.json` grows with every sent id. Delete it to resend everything after
  `start_date`, or trim old ids if it gets large.
- Each feed fetches at most `per_feed_limit` newest items per run. At hourly
  intervals that is far above the normal arrival rate.
- If a Telegram send fails mid-batch, already-sent items are persisted and the
  rest are retried on the next run.

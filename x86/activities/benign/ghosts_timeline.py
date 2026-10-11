#!/usr/bin/env python3
"""Generate a GHOSTS Lite config (application.json + timeline.json) that drives
a LiteHttp handler to browse an INTERNAL content target, with randomized timing.

Pointing GHOSTS at an internal host (not the real internet) is what makes the
benign traffic cross the router/Zeek sensor in the closed range. The timeline
schema matches cmu-sei/GHOSTS src/Ghosts.Client.Lite/src/config/timeline.json
(verified): a TimeLineHandlers list, each with HandlerType/Loop/TimeLineEvents;
each event has Command, CommandArgs (URLs), and DelayAfter ({random,min,max}).

application.json is written for STANDALONE operation (API/sockets/results off),
so the client runs purely from the local timeline with no GHOSTS API server.

GHOSTS cadence (verified against the v9.3.0 source): the LiteHttp handler fires
a *burst* of 1-9 page requests per scheduled run (no delay between them), then
the Quartz scheduler waits and repeats forever. The repeat interval in SECONDS
is DelayAfter/10 (GHOSTS divides the DelayAfter value by 10 and feeds it to
WithIntervalInSeconds, plus an internal +/-10% jitter). So to space bursts ~T
seconds apart we must write DelayAfter = T*10. This script takes the interval in
real seconds and does that conversion.

Usage:
  ghosts_timeline.py --target http://10.10.3.2:8080 --out <dir>
                     [--min-interval-s 8] [--max-interval-s 20] [--paths N]
"""

import argparse
import json
import random
from pathlib import Path

# A spread of realistic-looking site paths the content server will answer.
PATH_TEMPLATES = [
    "/", "/index.html", "/news/{n}", "/articles/{n}", "/search?q=item{n}",
    "/products/{n}", "/images/img{n}.png", "/profile/user{n}",
    "/docs/page{n}", "/api/v1/items/{n}", "/blog/{n}/comments",
    "/download/file{n}.pdf", "/cart", "/checkout", "/login", "/about",
]


def build_urls(target: str, count: int) -> list:
    urls = []
    for _ in range(count):
        tmpl = random.choice(PATH_TEMPLATES)
        urls.append(target.rstrip("/") + tmpl.format(n=random.randint(1, 9999)))
    return urls


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="internal content base URL, e.g. http://10.10.3.2:8080")
    ap.add_argument("--out", required=True, help="output dir for application.json + timeline.json")
    ap.add_argument("--min-interval-s", type=int, default=8,
                    help="min real seconds between bursts")
    ap.add_argument("--max-interval-s", type=int, default=20,
                    help="max real seconds between bursts")
    ap.add_argument("--paths", type=int, default=40, help="number of candidate URLs")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    out = Path(args.out)
    (out).mkdir(parents=True, exist_ok=True)

    # GHOSTS uses DelayAfter/10 as the repeat interval in seconds (see module
    # docstring), so convert desired real-second spacing to the DelayAfter unit.
    min_delay = max(args.min_interval_s, 1) * 10
    max_delay = max(args.max_interval_s, args.min_interval_s, 1) * 10

    # GHOSTS Lite drives HTTP through the handler serialized as "BrowserFirefox"
    # (its browser-less LiteHttp handler registers under that enum value — the
    # Lite sample config ships exactly this handler type). The browser handler
    # uses UtcTimeBlocks rather than UtcTimeOn/Off.
    timeline = {
        "Status": "Run",
        "TimeLineHandlers": [
            {
                "HandlerType": "BrowserFirefox",
                "Initial": "about:blank",
                "UtcTimeBlocks": ["00:00:00", "23:59:00"],
                "Loop": "True",
                "TimeLineEvents": [
                    {
                        "Command": "random",
                        "CommandArgs": build_urls(args.target, args.paths),
                        "DelayAfter": {
                            "random": True,
                            "min": min_delay,
                            "max": max_delay,
                        },
                        "DelayBefore": 0,
                    }
                ],
            }
        ],
    }

    # Standalone: no API server, no telemetry/updates, no socket heartbeat.
    application = {
        "ApiRootUrl": "",
        "Sockets": {"IsEnabled": False, "Heartbeat": 50000},
        "Id": {"IsEnabled": False},
        "AllowMultipleInstances": True,
        "EncodeHeaders": True,
        "ClientResults": {"IsEnabled": False, "IsSecure": False, "CycleSleep": 300000},
        "ClientUpdates": {"IsEnabled": False, "CycleSleep": 300000},
    }

    (out / "timeline.json").write_text(json.dumps(timeline, indent=2))
    (out / "application.json").write_text(json.dumps(application, indent=2))
    print(f"Wrote {out}/timeline.json ({args.paths} URLs → {args.target}, "
          f"burst every {args.min_interval_s}-{args.max_interval_s}s) and application.json")


if __name__ == "__main__":
    main()

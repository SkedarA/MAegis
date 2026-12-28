"""Historical certificate names on shared hosting platforms, via crt.live."""
import asyncio
import re
from datetime import date, datetime, timezone

import httpx

from .connectors import Connector
from .detection import normalize_domain


class HostedCT(Connector):
    name = "hosted_ct"
    interval = 12 * 3600
    platforms = ("pages.dev", "vercel.app", "netlify.app", "workers.dev", "github.io", "web.app")

    @staticmethod
    def parse_page(data, platform, target, after):
        if (not isinstance(data, dict) or data.get("apex") != platform
                or data.get("sort") != "name" or not isinstance(data.get("names"), list)
                or data.get("count") != len(data["names"]) or len(data["names"]) > 1000
                or not isinstance(data.get("has_more"), bool)):
            raise ValueError("Invalid archive page")
        cursor = data.get("next") if data["has_more"] else None
        if data["has_more"] and (not isinstance(cursor, str) or not cursor or len(cursor) > 255
                                 or cursor == after or not data["names"]):
            raise ValueError("Invalid archive cursor")
        matches = {}
        for row in data["names"]:
            if not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in ("name", "first_seen")):
                raise ValueError("Invalid archive row")
            host = row["name"].lower().removeprefix("*.")
            if not host.endswith("." + platform) or target not in host[:-(len(platform) + 1)]:
                raise ValueError("Unexpected archive scope")
            first = date.fromisoformat(row["first_seen"]).isoformat()
            if any(c in host for c in "/:@?#"):
                continue
            try:
                domain, _ = normalize_domain(host)
            except ValueError:
                continue
            matches[domain] = min(first, matches.get(domain, first))
        return matches, cursor

    async def fetch(self, target, checkpoint):
        if not re.fullmatch("[a-z0-9]+", target):
            raise ValueError("Invalid CT search label")
        now = datetime.now(timezone.utc)
        previous = checkpoint.get("platforms", {}) if checkpoint.get("target") == target else {}
        platforms = dict(previous)
        warnings = []
        observations = []
        requests = 0
        successful = 0
        async with httpx.AsyncClient(timeout=25, follow_redirects=False) as client:
            for platform in self.platforms:
                prior = previous.get(platform, {})
                last = prior.get("completed")
                if last and (now - datetime.fromisoformat(last)).total_seconds() < self.interval:
                    continue
                params = {"sort": "name", "limit": 1000, "filter": target}
                if prior.get("after"):
                    params["after"] = prior["after"]
                if requests:
                    await asyncio.sleep(0.6)
                requests += 1
                try:
                    response = await client.get("https://crt.live/api/v1/domain/" + platform, params=params)
                    response.raise_for_status()
                    matches, cursor = self.parse_page(response.json(), platform, target, prior.get("after"))
                except (httpx.HTTPError, ValueError) as exc:
                    code = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
                    warnings.append(f"{platform} HTTP {code}" if code else f"{platform} {type(exc).__name__}")
                    if code in (401, 403, 429):
                        break
                    continue
                successful += 1
                for domain, first in matches.items():
                    observations.append(self.observation(self.name, domain, {"domain": domain, "observed_at": first}))
                platforms[platform] = {"after": cursor} if cursor else {"completed": now.isoformat()}
                if cursor:
                    warnings.append(f"{platform} more pages pending")
        if warnings and not successful:
            raise ValueError("; ".join(warnings))
        state = {"target": target, "platforms": platforms, "last_poll": now.isoformat(),
                 "hosts_checked": len(observations)}
        if warnings:
            state["warning"] = "; ".join(warnings)
        return observations, state

"""Live Solana Devnet RPC telemetry + Hyperliquid Perps & Polymarket catalyst feeds."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

SOLANA_DEVNET_RPC = "https://api.devnet.solana.com"
SOLANA_EXPLORER_BASE = "https://explorer.solana.com"
POLYMARKET_GAMMA_URL = "https://gamma-api.polymarket.com/markets"
HYPERLIQUID_INFO_URL = "https://api.hyperliquid.xyz/info"

# Live Solana Devnet v0.3.0 Pyth-pinned Multi-Catalyst Basket & v0.2.0 Vault proofs
# Verified on https://explorer.solana.com/?cluster=devnet
TAILCOLLAR_PROGRAM_ID = "DKFRonJrb1JjcdHXCTjjVKtTjaryW1unZrn2ydS63MrL"
TAILCOLLAR_DEMO_VAULT_PDA = "Ak6xirA4RhAFFfQvN694WVUh7ysyBgArUxxaEmmcs4zY"
TAILCOLLAR_DEPLOY_SIG = "31gy5t2XJdtAsf1eEUa7pRMzYSkJhvhoegKgj36NrcLQjR7iAHUs9k6csUADE5nb3K1JNL59JcTLhLGMU3ayXFKm"
TAILCOLLAR_REBALANCE_SIG = "7gHoUVhFvic2xoQn2vRXstMRefix18MzPiD7R476LRFiDipVikonCAw8gDVBF9sv4iVbijXH4HeQW34fC1tiJFT"
TAILCOLLAR_SETTLE_SIG = "2kTcFRWfbbzVnuuYv6trYNyQcyaiZojh65P4Midn7E3TCgmGkPJsxjjxV2EetBPa74dBWs522GbwF8DRBei3Yh3P"
TAILCOLLAR_PYTH_REBALANCE_SIG = "7gHoUVhFvic2xoQn2vRXstMRefix18MzPiD7R476LRFiDipVikonCAw8gDVBF9sv4iVbijXH4HeQW34fC1tiJFT"
TAILCOLLAR_BASKET_PDA = "FoXUK8vknWfPd9a4nRqeR74KEKqgoFbd899szfPfLZNe"
TAILCOLLAR_BASKET_INIT_SIG = "2BLhXFqYy3DzHCAicmgTsCFgUi6fszdELZjwkS9jZEap2hGskGZhS5dy6NbVmp6QUgQp6AwAdJLAB48ruLmCovBj"
TAILCOLLAR_BASKET_REBALANCE_SIG = "2UwCuPqRPbFSZ1R4zJ4kJZ28AY7WmWDSYJB15aaNwCEvedHLcy5BRJKrfCbJ8Vi1tyeH4d4nFZs37e1zGhXGQkd6"
TAILCOLLAR_BASKET_SETTLE_SIG = "bYnZBtReAJFMTaEgcHC9s5xQVSCXf2GmjMHTXr8TLUokpU6r1uePnHdw38Ysz35fugQ7i1F6Uv2J851bsMcG7ou"


@dataclass(frozen=True)
class SolanaDevnetStatus:
    rpc_url: str
    slot: int
    reachable: bool
    program_id: str
    demo_vault_pda: str
    deploy_sig: str
    rebalance_sig: str
    settle_sig: str = ""
    pyth_rebalance_sig: str = ""
    basket_pda: str = ""
    basket_init_sig: str = ""
    basket_rebalance_sig: str = ""
    basket_settle_sig: str = ""


def probe_solana_devnet(
    rpc_url: str = SOLANA_DEVNET_RPC,
    timeout: float = 8.0,
) -> SolanaDevnetStatus:
    """Read-only JSON-RPC slot probe against Solana Devnet."""
    try:
        with httpx.Client(timeout=timeout) as client:
            r = client.post(rpc_url, json={"jsonrpc": "2.0", "id": 1, "method": "getSlot"})
            r.raise_for_status()
            slot = int(r.json().get("result") or 0)
            return SolanaDevnetStatus(
                rpc_url=rpc_url,
                slot=slot,
                reachable=slot > 0,
                program_id=TAILCOLLAR_PROGRAM_ID,
                demo_vault_pda=TAILCOLLAR_DEMO_VAULT_PDA,
                deploy_sig=TAILCOLLAR_DEPLOY_SIG,
                rebalance_sig=TAILCOLLAR_REBALANCE_SIG,
                settle_sig=TAILCOLLAR_SETTLE_SIG,
                pyth_rebalance_sig=TAILCOLLAR_PYTH_REBALANCE_SIG,
                basket_pda=TAILCOLLAR_BASKET_PDA,
                basket_init_sig=TAILCOLLAR_BASKET_INIT_SIG,
                basket_rebalance_sig=TAILCOLLAR_BASKET_REBALANCE_SIG,
                basket_settle_sig=TAILCOLLAR_BASKET_SETTLE_SIG,
            )
    except Exception:
        return SolanaDevnetStatus(
            rpc_url=rpc_url,
            slot=0,
            reachable=False,
            program_id=TAILCOLLAR_PROGRAM_ID,
            demo_vault_pda=TAILCOLLAR_DEMO_VAULT_PDA,
            deploy_sig=TAILCOLLAR_DEPLOY_SIG,
            rebalance_sig=TAILCOLLAR_REBALANCE_SIG,
            settle_sig=TAILCOLLAR_SETTLE_SIG,
            pyth_rebalance_sig=TAILCOLLAR_PYTH_REBALANCE_SIG,
            basket_pda=TAILCOLLAR_BASKET_PDA,
            basket_init_sig=TAILCOLLAR_BASKET_INIT_SIG,
            basket_rebalance_sig=TAILCOLLAR_BASKET_REBALANCE_SIG,
            basket_settle_sig=TAILCOLLAR_BASKET_SETTLE_SIG,
        )


def fetch_live_perp_markets(
    coins: tuple[str, ...] = ("SOL", "BTC", "ETH", "HYPE"),
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Fetch live perpetual mark prices, hourly funding, and annualized carry APR."""
    with httpx.Client(timeout=timeout) as client:
        resp = client.post(HYPERLIQUID_INFO_URL, json={"type": "metaAndAssetCtxs"})
        resp.raise_for_status()
        data = resp.json()

    universe = data[0].get("universe", [])
    ctxs = data[1]
    coin_idx = {str(u.get("name")): i for i, u in enumerate(universe)}

    out: list[dict[str, Any]] = []
    for coin in coins:
        idx = coin_idx.get(coin)
        if idx is None or idx >= len(ctxs):
            continue
        ctx = ctxs[idx]
        mark_px = float(ctx.get("markPx") or 0.0)
        funding_hr = float(ctx.get("funding") or 0.0)
        day_vol = float(ctx.get("dayNtlVlm") or 0.0)
        oi = float(ctx.get("openInterest") or 0.0) * mark_px
        if mark_px <= 0:
            continue
        funding_8h_bps = funding_hr * 8.0 * 10_000.0
        annual_funding_apr = funding_hr * 24.0 * 365.0 * 100.0
        out.append(
            {
                "symbol": f"{coin}-PERP",
                "coin": coin,
                "mark_price": round(mark_px, 4),
                "funding_hourly": funding_hr,
                "funding_8h_bps": round(funding_8h_bps, 3),
                "funding_apr_pct": round(annual_funding_apr, 2),
                "volume_24h_usd": round(day_vol, 2),
                "open_interest_usd": round(oi, 2),
            }
        )
    return out


_MACRO_CRYPTO_RE = re.compile(
    r"\b("
    r"fed|fomc|interest\s+rates?|rate\s+(?:cut|hike|hold)|cpi|inflation|recession|"
    r"btc|bitcoin|eth|ethereum|sol|solana|crypto|etf|tariff|treasury|nasdaq|s&p|"
    r"oil|gold|shutdown|debt\s+ceiling|gdp|nvidia|apple|tesla|openai"
    r")\b",
    re.IGNORECASE,
)
_SPORTS_RE = re.compile(
    r"\b(vs\.?|nba|nfl|nhl|mlb|ufc|fifa|premier\s+league|champions\s+league|ncaa|tennis|cricket)\b",
    re.IGNORECASE,
)
_BEARISH_RE = re.compile(
    r"\b(dip|drop|crash|fall|below|under|recession|hike|no\s+change|hold|tariff|shutdown|ban|default)\b",
    re.IGNORECASE,
)
_BULLISH_RE = re.compile(
    r"\b(cut|above|over|all[- ]time\s+high|ath|approve|approval|ceasefire|rally|surge)\b",
    re.IGNORECASE,
)


def _classify_polarity(question: str) -> str | None:
    """Classify catalyst risk polarity; return None for ambiguous questions instead of guessing."""
    if _BEARISH_RE.search(question):
        return "BEARISH_TAIL"
    if _BULLISH_RE.search(question):
        return "BULLISH_TAIL"
    return None


def _is_expired(
    row: dict[str, Any],
    now_utc: datetime,
    min_hours_to_expiry: float = 24.0,
) -> bool:
    raw_end = row.get("endDate") or row.get("endDateIso")
    if not raw_end or not isinstance(raw_end, str):
        return False
    try:
        iso = raw_end.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt <= (now_utc + timedelta(hours=min_hours_to_expiry))
    except ValueError:
        return False


def fetch_live_catalyst_markets(limit: int = 8, timeout: float = 10.0) -> list[dict[str, Any]]:
    """Fetch active macro/crypto/finance Polymarket tail catalysts (>24h to expiry, 5%..35% prob)."""
    now_utc = datetime.now(timezone.utc)
    params = {
        "active": "true",
        "closed": "false",
        "limit": "250",
        "order": "volume24hr",
        "ascending": "false",
    }
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(POLYMARKET_GAMMA_URL, params=params)
        resp.raise_for_status()
        rows = resp.json()

    catalysts: list[dict[str, Any]] = []
    for row in rows:
        if len(catalysts) >= limit:
            break
        q = str(row.get("question") or "").strip()
        if not q:
            continue
        if _SPORTS_RE.search(q) or not _MACRO_CRYPTO_RE.search(q):
            continue
        if _is_expired(row, now_utc):
            continue
        polarity = _classify_polarity(q)
        if polarity is None:
            continue

        raw_prices = row.get("outcomePrices")
        if isinstance(raw_prices, str):
            try:
                prices = json.loads(raw_prices)
            except json.JSONDecodeError:
                continue
        elif isinstance(raw_prices, list):
            prices = raw_prices
        else:
            continue
        if not prices or len(prices) < 2:
            continue
        try:
            yes_prob = float(prices[0])
        except (TypeError, ValueError):
            continue
        if yes_prob < 0.05 or yes_prob > 0.35:
            continue
        catalysts.append(
            {
                "id": str(row.get("id") or row.get("slug") or len(catalysts)),
                "slug": str(row.get("slug") or ""),
                "question": q,
                "polarity": polarity,
                "end_date": str(row.get("endDate") or ""),
                "yes_prob": round(yes_prob, 4),
                "yes_prob_bps": int(round(yes_prob * 10_000)),
                "volume_24h_usd": round(float(row.get("volume24hr") or 0.0), 2),
            }
        )
    return catalysts

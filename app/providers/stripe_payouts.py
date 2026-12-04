"""Stripe payouts: money on its way from Stripe to the bank.

Not a balance provider. It never owns an Actual account: it adds future-dated
rows to the account a bank already syncs into (where Stripe pays out), and the
bank import later takes each row over when the real deposit arrives (see
sync._find_manual_entry), so nothing shows twice.

Two kinds of row:
- payout: a payout Stripe has already made, with its exact amount and the day
  Stripe says it arrives (usually 1 to 3 days ahead);
- estimate: sales still pending in Stripe, one row per day their money becomes
  available, dated when that day's payout should reach the bank. They turn
  into the real payout once Stripe makes it.

Only reads. The key needs Read on Balance and Payouts, nothing else.
"""
import datetime
import logging
import os
import statistics
from collections import defaultdict
from decimal import Decimal

import requests

log = logging.getLogger(__name__)

# BRIDGE_STRIPE_API only points tests at a stand-in Stripe.
STRIPE_API = os.environ.get("BRIDGE_STRIPE_API", "https://api.stripe.com/v1")
# Payouts that left Stripe this long ago are no longer read: by then the bank
# has the deposit.
PAYOUT_LOOKBACK_DAYS = 10
# Sales older than this are long out of pending (Stripe's longest normal hold
# is about two weeks).
PENDING_LOOKBACK_DAYS = 30
DEFAULT_PAYOUT_DAYS = 2
# Payouts made by hand count as regular with this many in this many days.
REGULAR_PAYOUTS = 3
REGULAR_WINDOW_DAYS = 30
OPEN_PAYOUT = ("pending", "in_transit")
GONE_PAYOUT = ("failed", "canceled")


class StripeKeyError(Exception):
    """The key was refused, or lacks a permission. The message is for people."""


def _day(ts):
    return datetime.datetime.fromtimestamp(int(ts), tz=datetime.timezone.utc).date()


def _next_business_day(d):
    while d.weekday() >= 5:
        d += datetime.timedelta(days=1)
    return d


def _money(minor, currency):
    # Zero-decimal currencies (JPY, KRW, ...) are not divided by 100.
    if (currency or "").lower() in {"bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga",
                                    "pyg", "rwf", "ugx", "vnd", "vuv", "xaf", "xof", "xpf"}:
        return Decimal(int(minor))
    return (Decimal(int(minor)) / 100).quantize(Decimal("0.01"))


def short_day(d):
    """'Fri 5 Dec': day first, as everywhere in Bridge Bank."""
    return f"{d.strftime('%a')} {d.day} {d.strftime('%b')}"


class StripePayoutsProvider:
    name = "stripe"
    display_name = "Stripe"
    kind = "payouts"
    credential_fields = [
        {"key": "api_key", "label": "Stripe restricted key", "type": "password",
         "placeholder": "rk_live_...",
         "help": "In Stripe, go to Developers → API keys → Create secret key. Choose Building "
                 "your own integration, then Custom permissions, set Balance and Payouts to Read "
                 "and create the key.",
         "help_url": "https://dashboard.stripe.com/apikeys/create"},
    ]

    def __init__(self, session=None):
        self.http = session or requests

    # -- HTTP ---------------------------------------------------------------

    def _get(self, credentials, path, params=None):
        key = (credentials or {}).get("api_key", "").strip()
        resp = self.http.get(f"{STRIPE_API}{path}", params=params or {},
                             auth=(key, ""), timeout=20)
        if resp.status_code in (401, 403):
            raise StripeKeyError(self._key_problem(resp, path))
        resp.raise_for_status()
        return resp.json()

    @staticmethod
    def _key_problem(resp, path):
        area = "Payouts" if "payout" in path else "Balance"
        try:
            text = (resp.json().get("error") or {}).get("message") or ""
        except Exception:
            text = ""
        if resp.status_code == 401:
            return "Stripe did not accept this key. Copy it again from Stripe."
        if "permission" in text.lower() or resp.status_code == 403:
            return f"This key can't read {area}. In Stripe, edit the key and set {area} to Read."
        return "Stripe refused this key."

    def _list(self, credentials, path, params, limit_pages=10):
        items, params = [], dict(params, limit=100)
        for _ in range(limit_pages):
            page = self._get(credentials, path, params)
            data = page.get("data") or []
            items.extend(data)
            if not page.get("has_more") or not data:
                break
            params["starting_after"] = data[-1]["id"]
        return items

    # -- Setup --------------------------------------------------------------

    def validate_credentials(self, credentials):
        """True when the key reads all three things the sync needs.

        Raises StripeKeyError with words for the setup page otherwise.
        """
        key = (credentials or {}).get("api_key", "").strip()
        if not key.startswith(("rk_", "sk_")):
            raise StripeKeyError("That doesn't look like a Stripe key. It starts with rk_live_.")
        self._get(credentials, "/balance")
        self._get(credentials, "/payouts", {"limit": 1})
        self._get(credentials, "/balance_transactions", {"limit": 1})
        return True

    # -- What's coming ------------------------------------------------------

    def upcoming(self, credentials, today=None):
        """Everything on its way to the bank, plus payouts that fell through.

        Returns dicts: {key, kind ('payout' | 'estimate' | 'gone'), date,
        amount (Decimal, in the payout currency), status, note}. A payout's key
        is its Stripe id; an estimate's is 'est:<expected arrival day>'.
        """
        today = today or datetime.datetime.now(datetime.timezone.utc).date()
        since = datetime.datetime.combine(today - datetime.timedelta(days=PAYOUT_LOOKBACK_DAYS),
                                          datetime.time(), tzinfo=datetime.timezone.utc)
        payouts = self._list(credentials, "/payouts",
                             {"arrival_date[gte]": int(since.timestamp())})
        balance = self._get(credentials, "/balance")
        pending_since = datetime.datetime.combine(
            today - datetime.timedelta(days=PENDING_LOOKBACK_DAYS), datetime.time(),
            tzinfo=datetime.timezone.utc)
        txns = self._list(credentials, "/balance_transactions",
                          {"created[gte]": int(pending_since.timestamp())})
        # The latest payouts whatever their date: how this account gets paid
        # (automatic or by hand) and how long a payout takes to arrive.
        recent = self._get(credentials, "/payouts", {"limit": 20}).get("data") or []
        return plan_upcoming(payouts, balance, txns, today, recent=recent)


def _payout_currency(payouts, balance):
    """The currency Stripe pays this bank in: the latest payout's, else the balance's."""
    for p in sorted(payouts, key=lambda p: p.get("created", 0), reverse=True):
        if p.get("currency"):
            return p["currency"]
    for part in (balance or {}).get("available") or []:
        return part.get("currency")
    return "eur"


def _payout_lag_days(payouts):
    """Days from Stripe making an automatic payout to the bank getting it."""
    lags = [(_day(p["arrival_date"]) - _day(p["created"])).days
            for p in payouts
            if p.get("automatic") and p.get("status") == "paid"
            and p.get("arrival_date") and p.get("created")]
    lags = [d for d in lags if 0 <= d <= 14]
    return int(statistics.median(lags)) if lags else DEFAULT_PAYOUT_DAYS


def plan_upcoming(payouts, balance, txns, today, recent=None):
    """The rows Bridge Bank should have, from what Stripe returned. No I/O.

    recent: the account's latest payouts, any date (defaults to payouts).
    """
    recent = payouts if recent is None else recent
    currency = _payout_currency(payouts, balance)
    out = []
    for p in payouts:
        status = p.get("status")
        if p.get("currency") != currency or not p.get("arrival_date"):
            continue
        amount = _money(p.get("amount", 0), currency)
        arrives = _day(p["arrival_date"])
        if status in GONE_PAYOUT:
            out.append({"key": p["id"], "kind": "gone", "date": arrives, "amount": amount,
                        "status": status, "note": ""})
            continue
        # Paid payouts that arrived before today are already at the bank: a row
        # for one would show it twice.
        if status in OPEN_PAYOUT or (status == "paid" and arrives >= today):
            out.append({"key": p["id"], "kind": "payout", "date": arrives, "amount": amount,
                        "status": status,
                        "note": f"Stripe payout on its way, arrives {short_day(arrives)}"})

    # With no payout yet there is nothing to say how this account gets paid.
    if not recent:
        return out
    # Automatic payouts: the money reaches the bank a few days after it becomes
    # available, as the last payouts took. Payouts made by hand: dated the day
    # the money can be paid out, the day the person pays it out.
    automatic = any(p.get("automatic") for p in recent)
    # Paid out by hand only now and then: no telling when, so no estimates
    # (they would sit on a day that keeps moving). Same rule as Klartion.
    regular = sum(1 for p in recent if p.get("status") == "paid" and p.get("created")
                  and (today - _day(p["created"])).days <= REGULAR_WINDOW_DAYS) >= REGULAR_PAYOUTS
    if not (automatic or regular):
        return out
    lag = _payout_lag_days(recent) if automatic else 0
    by_day = defaultdict(lambda: [Decimal(0), 0, set()])
    for t in txns:
        if t.get("status") != "pending" or t.get("currency") != currency:
            continue
        if t.get("type") in ("payout", "payout_cancel", "payout_failure"):
            continue
        available = _day(t["available_on"])
        arrives = max(available, today)
        if automatic:
            arrives = _next_business_day(arrives + datetime.timedelta(days=lag))
        slot = by_day[arrives]
        slot[0] += _money(t.get("net", 0), currency)
        if t.get("type") in ("charge", "payment"):
            slot[1] += 1
            slot[2].add(_day(t["created"]))
    # Money already available but not yet in a payout goes out with the next one.
    available_now = sum((_money(part.get("amount", 0), currency)
                         for part in (balance or {}).get("available") or []
                         if part.get("currency") == currency), Decimal(0))
    if available_now > 0:
        arrives = (_next_business_day(today + datetime.timedelta(days=max(lag, 1)))
                   if automatic else today)
        by_day[arrives][0] += available_now
    for arrives, (amount, sales, sold_on) in sorted(by_day.items()):
        if amount <= 0:
            continue
        if sales:
            days = ", ".join(f"{d.day} {d.strftime('%b')}" for d in sorted(sold_on))
            what = f"{sales} sale{'s' if sales != 1 else ''} on {days}"
        else:
            what = "money already in Stripe"
        out.append({"key": f"est:{arrives.isoformat()}", "kind": "estimate", "date": arrives,
                    "amount": amount, "status": "estimate",
                    "note": f"Stripe estimate: {what}, expected {short_day(arrives)}"})
    return out

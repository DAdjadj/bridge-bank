from .base import BalanceProvider
from .etoro import EtoroProvider
from .binance import BinanceProvider
from .stripe_payouts import StripePayoutsProvider

PROVIDERS = {
    "etoro": EtoroProvider,
    "binance": BinanceProvider,
}


# Not balance providers: these add rows to an account a bank already syncs.
PAYOUT_PROVIDERS = {
    "stripe": StripePayoutsProvider,
}


def get_provider(name: str):
    cls = PROVIDERS.get(name) or PAYOUT_PROVIDERS.get(name)
    if not cls:
        raise ValueError(f"Unknown provider: {name}")
    return cls()


def get_all_providers() -> list[dict]:
    """Return provider metadata for the UI."""
    result = []
    for key, cls in PROVIDERS.items():
        p = cls()
        result.append({
            "key": key,
            "display_name": p.display_name,
            "credential_fields": p.credential_fields,
        })
    return result

"""A bank correcting a booking date keeps one copy, end to end.

Enable Banking builds entry_reference from the booking date for banks with no
IDs of their own, so a corrected date comes back as a new reference on a new
day. These run the real sync loop against an in-memory Actual budget, like
test_manual_entry_match.
"""
import contextlib
import datetime
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from sqlmodel import Session, SQLModel, create_engine
from actual.database import strong_reference_session
from actual.queries import create_account, get_transactions

from app import sync

ACCOUNT = {"id": 1, "actual_account": "Checking", "bank_name": "Test Bank",
           "bank_country": "SE", "start_sync_date": "2026-11-01"}


def bank_line(ref, amount, payee, day):
    return {
        "entry_reference": ref,
        "status": "BOOK",
        "booking_date": f"2026-11-{day:02d}",
        "transaction_amount": {"amount": str(abs(amount)), "currency": "EUR"},
        "credit_debit_indicator": "DBIT" if amount < 0 else "CRDT",
        "creditor": {"name": payee},
    }


class DateCorrectedSyncTest(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite:///:memory:")
        SQLModel.metadata.create_all(engine)
        self.session = strong_reference_session(Session(engine))
        self.account = create_account(self.session, "Checking")
        self.session.commit()
        self.state = {"accounts": {}}
        self.actual = SimpleNamespace(session=self.session, commit=self.session.commit)

        @contextlib.contextmanager
        def fake_client(label):
            yield self.actual

        patches = [
            patch.object(sync, "_actual_client", fake_client),
            patch.object(sync, "_get_session", return_value=(None, "uid")),
            patch.object(sync, "resolve_actual_account", return_value=self.account),
            patch.object(sync, "_load_ruleset_tolerant"),
            patch.object(sync, "_run_ruleset_tolerant"),
            patch.object(sync, "_run_rules_on_transfer_counterparts"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def sync(self, *lines):
        with patch.object(sync, "_fetch_transactions", return_value=list(lines)) as fetch:
            ok, _, msg = sync._sync_account(dict(ACCOUNT), self.state)
        self.assertTrue(ok, msg)
        return fetch.call_args.args[1]

    def transactions(self):
        return list(get_transactions(self.session, account=self.account))

    def test_a_corrected_booking_date_moves_the_copy(self):
        self.sync(bank_line("20261104-1", -12.50, "ICA MAXI", 4),
                  bank_line("20261104-2", -3.00, "PRESSBYRAN", 4))

        self.sync(bank_line("20261105-1", -12.50, "ICA MAXI", 5),
                  bank_line("20261104-1", -3.00, "PRESSBYRAN", 4))

        rows = sorted(self.transactions(), key=lambda t: t.amount)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].financial_id, "20261105-1")
        self.assertEqual(rows[0].get_date(), datetime.date(2026, 11, 5))

    def test_a_new_purchase_next_day_is_still_added(self):
        """The first coffee's own booking is still there, so the second is new."""
        self.sync(bank_line("a", -2.50, "CAFE", 4))

        self.sync(bank_line("a", -2.50, "CAFE", 4), bank_line("b", -2.50, "CAFE", 5))

        self.assertEqual(len(self.transactions()), 2)

    def test_later_syncs_recheck_three_days_but_not_before_the_start(self):
        first = self.sync(bank_line("a", -2.50, "CAFE", 4))
        self.assertEqual(first, datetime.date(2026, 11, 1))

        self.state["accounts"]["1"]["last_sync_date"] = "2026-11-10"
        self.assertEqual(self.sync(), datetime.date(2026, 11, 7))

        self.state["accounts"]["1"]["last_sync_date"] = "2026-11-02"
        self.assertEqual(self.sync(), datetime.date(2026, 11, 1))


if __name__ == "__main__":
    unittest.main()

"""Stripe payouts show in Actual before they reach the bank, and only once.

Bridge Bank adds what Stripe is paying out to the account the bank syncs into,
dated the day it arrives. When the bank's deposit comes in, the bank import
takes that same row over (app.sync._find_manual_entry), so it is never doubled.

plan_upcoming is checked on Stripe-shaped data; the rest runs the real sync
code against an in-memory Actual budget.
"""
import contextlib
import datetime
import unittest
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import patch

from sqlmodel import Session, SQLModel, create_engine
from actual.database import strong_reference_session
from actual.queries import create_account, create_transaction, get_transactions

from app import sync, log_redact
REAL_LOAD_RULES, REAL_RUN_RULES = sync._load_ruleset_tolerant, sync._run_ruleset_tolerant
from app.providers.stripe_payouts import plan_upcoming, StripePayoutsProvider, StripeKeyError

UTC = datetime.timezone.utc
TODAY = datetime.date(2026, 12, 3)  # a Thursday


def ts(y, m, d):
    return int(datetime.datetime(y, m, d, tzinfo=UTC).timestamp())


def payout(pid, cents, arrives, status="in_transit", created=None, automatic=True):
    return {"id": pid, "amount": cents, "currency": "eur", "status": status,
            "arrival_date": ts(*arrives), "created": ts(*(created or arrives)),
            "automatic": automatic}


def sale(net_cents, created, available, status="pending", kind="charge"):
    return {"id": f"txn_{net_cents}_{created}", "net": net_cents, "currency": "eur",
            "status": status, "type": kind, "created": ts(*created),
            "available_on": ts(*available)}


HISTORY = [payout(f"po_old{i}", 2831, (2026, 11, 10 + i), status="paid",
                  created=(2026, 11, 8 + i)) for i in range(3)]  # 2 days, every time


class PlanTest(unittest.TestCase):
    def plan(self, payouts=(), txns=(), available=0):
        balance = {"available": [{"amount": available, "currency": "eur"}], "pending": []}
        return plan_upcoming(list(payouts), balance, list(txns), TODAY)

    def test_payout_on_its_way_is_a_row_with_its_exact_day(self):
        [row] = self.plan([payout("po_1", 2834, (2026, 12, 5))])
        self.assertEqual(row["kind"], "payout")
        self.assertEqual(row["amount"], Decimal("28.34"))
        self.assertEqual(row["date"], datetime.date(2026, 12, 5))
        self.assertEqual(row["note"], "Stripe payout on its way, arrives Sat 5 Dec")

    def test_paid_payout_that_already_arrived_is_left_to_the_bank(self):
        self.assertEqual(self.plan([payout("po_1", 2834, (2026, 12, 1), status="paid")]), [])

    def test_failed_payout_is_reported_gone(self):
        [row] = self.plan([payout("po_1", 2834, (2026, 12, 5), status="failed")])
        self.assertEqual(row["kind"], "gone")

    def test_pending_sales_become_one_estimate_per_arrival_day(self):
        rows = self.plan(HISTORY, [
            sale(2831, (2026, 12, 2), (2026, 12, 4)),
            sale(2831, (2026, 12, 3), (2026, 12, 4)),
            sale(-500, (2026, 12, 3), (2026, 12, 4), kind="refund"),
        ])
        [est] = rows
        self.assertEqual(est["kind"], "estimate")
        self.assertEqual(est["amount"], Decimal("51.62"))
        # available Fri 4 Dec + 2 days = Sun 6 Dec, which moves to Monday
        self.assertEqual(est["date"], datetime.date(2026, 12, 7))
        self.assertEqual(est["key"], "est:2026-12-07")
        self.assertEqual(est["note"], "Stripe estimate: 2 sales on 2 Dec, 3 Dec, expected Mon 7 Dec")

    def test_manual_payouts_date_estimates_on_the_available_day(self):
        """Paid out by hand: dated the day the money can be withdrawn, no lag."""
        manual = [dict(p, automatic=False) for p in HISTORY]
        [est] = self.plan(manual, [sale(2880, (2026, 12, 1), (2026, 12, 8), kind="payment"),
                                   sale(2831, (2026, 12, 3), (2026, 12, 8))])
        self.assertEqual(est["date"], datetime.date(2026, 12, 8))
        self.assertEqual(est["amount"], Decimal("57.11"))

    def test_no_estimates_before_stripe_ever_paid_out(self):
        self.assertEqual(self.plan([], [sale(2831, (2026, 12, 2), (2026, 12, 4))], available=1000), [])

    def test_manual_available_money_is_today_when_payouts_are_regular(self):
        manual = [dict(p, automatic=False) for p in HISTORY]
        balance = {"available": [{"amount": 1000, "currency": "eur"}]}
        [est] = plan_upcoming([], balance, [], TODAY, recent=manual)
        self.assertEqual(est["date"], TODAY)

    def test_rare_manual_payouts_get_no_estimates(self):
        rare = [dict(p, automatic=False) for p in HISTORY[:2]]
        self.assertEqual(plan_upcoming([], {"available": []},
                                       [sale(2831, (2026, 12, 3), (2026, 12, 8))], TODAY, recent=rare), [])

    def test_manual_available_money_is_left_out_when_payouts_are_rare(self):
        rare = [dict(HISTORY[0], automatic=False, created=ts(2026, 9, 1))]
        balance = {"available": [{"amount": 1000, "currency": "eur"}]}
        self.assertEqual(plan_upcoming([], balance, [], TODAY, recent=rare), [])

    def test_money_already_available_goes_with_the_next_payout(self):
        [est] = self.plan(HISTORY, available=1000)
        self.assertEqual(est["amount"], Decimal("10.00"))
        self.assertEqual(est["date"], datetime.date(2026, 12, 7))  # Sat 5 -> Mon 7


class FakeResponse:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class KeyTest(unittest.TestCase):
    def provider(self, refuse_path=None, status=403):
        class Http:
            def get(_, url, params=None, auth=None, timeout=None):
                if refuse_path and url.endswith(refuse_path):
                    return FakeResponse(status, {"error": {"message": "does not have the required permissions"}})
                return FakeResponse(200, {"data": [], "has_more": False, "available": []})
        return StripePayoutsProvider(session=Http())

    def test_a_good_key_validates(self):
        self.assertTrue(self.provider().validate_credentials({"api_key": "rk_live_x"}))

    def test_missing_payouts_permission_says_which(self):
        with self.assertRaises(StripeKeyError) as e:
            self.provider("/payouts").validate_credentials({"api_key": "rk_live_x"})
        self.assertIn("set Payouts to Read", str(e.exception))

    def test_not_a_key(self):
        with self.assertRaises(StripeKeyError):
            self.provider().validate_credentials({"api_key": "hello"})

    def test_keys_never_reach_the_support_log(self):
        out = log_redact.sanitize_logs("using rk_live_51AbCdEfGh and sk_test_9ZyX")
        self.assertNotIn("51AbCdEfGh", out)
        self.assertNotIn("9ZyX", out)


BANK = {"id": 1, "actual_account": "Business", "bank_name": "Test Bank",
        "bank_country": "PT", "start_sync_date": "2026-11-01"}
STRIPE = {"id": 2, "actual_account": "Business", "bank_name": "Stripe", "provider": "stripe",
          "provider_credentials": "x", "sync_mode": "payouts"}


def bank_deposit(ref, amount, day, status="BOOK"):
    return {"entry_reference": ref, "status": status, "booking_date": f"2026-12-{day:02d}",
            "transaction_amount": {"amount": f"{amount:.2f}", "currency": "EUR"},
            "credit_debit_indicator": "CRDT", "debtor": {"name": "STRIPE"},
            "remittance_information": ["DAVID ALVES Payment from Stripe"]}


class PayoutRowsTest(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite:///:memory:")
        SQLModel.metadata.create_all(engine)
        self.session = strong_reference_session(Session(engine))
        self.account = create_account(self.session, "Business")
        self.session.commit()
        self.state = {"accounts": {}}
        self.actual = SimpleNamespace(session=self.session, commit=self.session.commit)
        self.upcoming = []

        @contextlib.contextmanager
        def fake_client(label):
            yield self.actual

        class FakeProvider:
            display_name = "Stripe"
            def upcoming(_, credentials):
                return list(self.upcoming)

        patches = [
            patch.object(sync, "_actual_client", fake_client),
            patch.object(sync, "_get_session", return_value=(None, "uid")),
            patch.object(sync, "resolve_actual_account", return_value=self.account),
            patch.object(sync, "_load_ruleset_tolerant"),
            patch.object(sync, "_run_ruleset_tolerant"),
            patch.object(sync, "_run_rules_on_transfer_counterparts"),
            patch("app.providers.get_provider", return_value=FakeProvider()),
            patch("app.crypto.decrypt_credentials", return_value={"api_key": "rk_test"}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def stripe(self, *rows):
        self.upcoming = list(rows)
        ok, _, msg = sync._sync_account(dict(STRIPE), self.state)
        self.assertTrue(ok, msg)

    def bank(self, *lines):
        with patch.object(sync, "_fetch_transactions", return_value=list(lines)):
            ok, _, msg = sync._sync_account(dict(BANK), self.state)
        self.assertTrue(ok, msg)

    def rows(self):
        return sorted(get_transactions(self.session, account=self.account), key=lambda t: t.date)

    @staticmethod
    def po(key, amount, day, kind="payout"):
        date = datetime.date(2026, 12, day)
        note = (f"Stripe payout on its way, arrives {date.day} Dec" if kind == "payout"
                else f"Stripe estimate: 1 sale, expected {date.day} Dec")
        return {"key": key, "kind": kind, "date": date, "amount": Decimal(str(amount)),
                "status": kind, "note": note}

    def test_payout_then_bank_deposit_is_one_transaction(self):
        self.stripe(self.po("po_1", 28.34, 5))
        [t] = self.rows()
        self.assertFalse(t.cleared)
        self.assertEqual(t.payee.name, "Stripe")
        self.assertEqual(t.get_date(), datetime.date(2026, 12, 5))

        self.bank(bank_deposit("ref-1", 28.34, 5))
        [t] = self.rows()
        self.assertTrue(t.cleared)
        self.assertEqual(t.financial_id, "ref-1")
        self.assertEqual(t.notes, "DAVID ALVES Payment from Stripe")

        # Stripe still lists it as paid today: not added back.
        self.stripe(self.po("po_1", 28.34, 5))
        self.assertEqual(len(self.rows()), 1)

    def test_running_twice_adds_nothing(self):
        self.stripe(self.po("po_1", 28.34, 5))
        self.stripe(self.po("po_1", 28.34, 5))
        self.assertEqual(len(self.rows()), 1)

    def test_estimate_turns_into_its_payout_and_keeps_the_category(self):
        self.stripe(self.po("est:2026-12-08", 28.31, 8, kind="estimate"))
        [t] = self.rows()
        from actual.queries import get_or_create_category
        t.category = get_or_create_category(self.session, "Income")
        self.session.commit()
        first_id = t.id

        self.stripe(self.po("po_9", 28.31, 9))
        [t] = self.rows()
        self.assertEqual(t.id, first_id)
        self.assertEqual(t.get_date(), datetime.date(2026, 12, 9))
        self.assertEqual(t.category.name, "Income")
        self.assertTrue(t.notes.startswith("Stripe payout on its way"))

    def test_estimate_that_comes_to_nothing_is_removed(self):
        self.stripe(self.po("est:2026-12-08", 28.31, 8, kind="estimate"))
        self.stripe()
        self.assertEqual(self.rows(), [])

    def test_failed_payout_is_removed(self):
        self.stripe(self.po("po_1", 28.34, 5))
        gone = dict(self.po("po_1", 28.34, 5), kind="gone")
        self.stripe(gone)
        self.assertEqual(self.rows(), [])

    def test_a_row_the_person_deleted_is_not_added_back(self):
        self.stripe(self.po("po_1", 28.34, 5))
        [t] = self.rows()
        t.delete()
        self.session.commit()
        self.stripe(self.po("po_1", 28.34, 5))
        self.assertEqual(self.rows(), [])

    def test_deposit_the_bank_already_has_is_not_added(self):
        self.bank(bank_deposit("ref-1", 28.34, 3))
        self.stripe(self.po("po_1", 28.34, 3))
        self.assertEqual(len(self.rows()), 1)

    def test_a_stripe_row_typed_by_hand_is_left_alone(self):
        create_transaction(self.session, datetime.date(2026, 12, 8), self.account, "Stripe",
                           "Bbank", amount=28.31, cleared=False)
        self.session.commit()
        self.stripe(self.po("est:2026-12-08", 28.31, 8, kind="estimate"))
        [t] = self.rows()
        self.assertEqual(t.notes, "Bbank")

        self.bank(bank_deposit("ref-1", 28.31, 8))
        [t] = self.rows()
        self.assertEqual(t.financial_id, "ref-1")
        self.assertEqual(t.notes, "Bbank")

    def test_amount_or_day_change_updates_the_row(self):
        self.stripe(self.po("po_1", 28.34, 5))
        self.stripe(self.po("po_1", 30.00, 7))
        [t] = self.rows()
        self.assertEqual(t.get_amount(), Decimal("30.00"))
        self.assertEqual(t.get_date(), datetime.date(2026, 12, 7))

    def test_two_equal_payouts_the_bank_could_not_tell_apart(self):
        """Rows on 4 and 6 Dec, one deposit on 5 Dec: the bank adds its own copy
        (a tie), and once the 4 Dec payout has arrived its row goes."""
        self.stripe(self.po("po_a", 28.31, 4), self.po("po_b", 28.31, 6))
        self.bank(bank_deposit("ref-1", 28.31, 5))
        self.assertEqual(len(self.rows()), 3)

        with patch.object(sync.datetime, "date", wraps=datetime.date) as d:
            d.today.return_value = datetime.date(2026, 12, 5)
            self.stripe(self.po("po_b", 28.31, 6))  # po_a is paid and past: no longer listed
        rows = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(sorted(t.financial_id or "" for t in rows), ["", "ref-1"])

    def on_day(self, day, *rows):
        with patch.object(sync.datetime, "date", wraps=datetime.date) as d:
            d.today.return_value = datetime.date(2026, 12, day)
            self.stripe(*rows)

    def test_deposit_that_took_over_the_estimate_is_the_payout(self):
        """The bank syncs before Stripe, so a same-day payout's deposit can take
        over the estimate before Stripe is seen to have made the payout."""
        self.stripe(self.po("est:2026-12-15", 38.49, 15, kind="estimate"))
        self.bank(bank_deposit("ref-1", 38.49, 15))
        self.on_day(15, self.po("po_1", 38.49, 15))
        [t] = self.rows()
        self.assertEqual(t.financial_id, "ref-1")
        self.on_day(16)
        self.assertEqual(len(self.rows()), 1)

    def test_one_deposit_answers_for_one_payout_only(self):
        self.stripe(self.po("est:2026-12-15", 38.49, 15, kind="estimate"))
        self.bank(bank_deposit("ref-1", 38.49, 15))
        self.on_day(15, self.po("po_1", 38.49, 15), self.po("po_2", 38.49, 16))
        self.assertEqual(sorted(t.financial_id or "" for t in self.rows()), ["", "ref-1"])

    def test_a_new_estimate_of_the_same_amount_still_shows(self):
        self.stripe(self.po("est:2026-12-15", 38.49, 15, kind="estimate"))
        self.bank(bank_deposit("ref-1", 38.49, 15))
        self.on_day(15, self.po("po_1", 38.49, 15),
                    self.po("est:2026-12-17", 38.49, 17, kind="estimate"))
        self.assertEqual(len(self.rows()), 2)

    def test_a_double_left_by_an_earlier_version_is_removed(self):
        self.stripe(self.po("est:2026-12-15", 38.49, 15, kind="estimate"))
        self.bank(bank_deposit("ref-1", 38.49, 15))
        extra = create_transaction(self.session, datetime.date(2026, 12, 15), self.account, "Stripe",
                                   "Stripe payout on its way, arrives Tue 15 Dec",
                                   amount=38.49, cleared=False)
        self.session.commit()
        rows = self.state["accounts"]["2"]["payout_rows"]
        rows["est:2026-12-15"]["done"] = True
        rows["po_1"] = {"txn": str(extra.id), "date": "2026-12-15", "done": False}
        self.on_day(18)
        [t] = self.rows()
        self.assertEqual(t.financial_id, "ref-1")
        self.on_day(19)
        self.assertEqual(len(self.rows()), 1)

    def test_disconnect_takes_rows_no_bank_took_over(self):
        self.stripe(self.po("po_1", 28.34, 5), self.po("po_2", 10.00, 9))
        self.bank(bank_deposit("ref-1", 28.34, 5))
        with patch.object(sync, "_load_state", return_value=self.state), \
             patch.object(sync, "_save_state"):
            self.assertEqual(sync.remove_payout_rows(dict(STRIPE)), 1)
        [t] = self.rows()
        self.assertEqual(t.financial_id, "ref-1")
        self.assertEqual(self.state["accounts"]["2"]["payout_rows"], {})

    def test_rules_run_when_the_bank_takes_a_row_over(self):
        from actual.queries import create_rule, get_or_create_category
        from actual.rules import Rule, Condition, Action, ConditionType
        income = get_or_create_category(self.session, "Income")
        create_rule(self.session, Rule(
            conditions=[Condition(field="imported_description", op=ConditionType.CONTAINS, value="STRIPE")],
            actions=[Action(field="category", value=income.id)], operation="and"))
        self.session.commit()
        self.stripe(self.po("po_1", 28.34, 5))
        with patch.object(sync, "_load_ruleset_tolerant", REAL_LOAD_RULES), \
             patch.object(sync, "_run_ruleset_tolerant", REAL_RUN_RULES):
            self.bank(bank_deposit("ref-1", 28.34, 6))
        [t] = self.rows()
        self.assertEqual(t.category.name, "Income")
        self.assertEqual(t.get_date(), datetime.date(2026, 12, 6))

    def test_stripe_row_is_never_a_transfer_candidate(self):
        self.stripe(self.po("po_1", 28.34, 5))
        [t] = self.rows()
        self.assertFalse(sync._is_transfer_candidate(t, {t.acct}))


class SharingTest(unittest.TestCase):
    def test_stripe_may_share_the_banks_account(self):
        from sqlmodel import Session as S
        engine = create_engine("sqlite:///:memory:")
        SQLModel.metadata.create_all(engine)
        session = strong_reference_session(S(engine))
        business = create_account(session, "Business")
        session.commit()
        bank = dict(BANK, actual_account_id=business.id)
        with patch.object(sync.db, "get_all_bank_accounts", return_value=[bank, dict(STRIPE)]), \
             patch.object(sync, "_remember_actual_account"):
            self.assertEqual(sync.resolve_actual_account(session, dict(STRIPE)).id, business.id)
        self.assertEqual(sync.bank_label(STRIPE), "Stripe → Business")


if __name__ == "__main__":
    unittest.main()

"""Dedup for bookings whose entry_reference the bank changed after we imported them.

Banks sometimes renumber transactions: Bankinter PT sends a new reference on
every fetch, and a bank moving to a new Enable Banking connector (ING to API v4,
September 2026) may send new ones after a reconnect. Deduping on the reference
alone then re-imports everything still inside the fetch window.
"""
import datetime
import unittest

from app.sync import FetchedBookings, _find_imported_duplicate


class FakeTransaction:
    def __init__(self, txn_id, amount, imported_description, date, financial_id):
        self.id = txn_id
        self.amount = amount
        self.imported_description = imported_description
        self.financial_id = financial_id
        self.is_child = 0
        self.cleared = True
        self._date = date

    def get_date(self):
        return self._date


def txn(txn_id, amount, description, day, financial_id):
    return FakeTransaction(txn_id, amount, description, datetime.date(2026, 10, day), financial_id)


def find(existing, claimed, amount, description, live_refs, day=4):
    return _find_imported_duplicate(
        existing, claimed, datetime.date(2026, 10, day), amount, description, live_refs=live_refs
    )


class ChangedReferenceTest(unittest.TestCase):
    def test_matches_the_old_copy_when_its_reference_is_gone(self):
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 4, "old-1")]

        match = find(existing, set(), -12.50, "ALBERT HEIJN 1234", live_refs={"new-1"})

        self.assertIs(match, existing[0])

    def test_never_matches_a_copy_whose_reference_is_still_sent(self):
        """A second identical purchase is new, not a renumbered first one."""
        existing = [txn("a", -250, "CAFE DE PIJP", 4, "ref-1")]

        match = find(existing, set(), -2.50, "CAFE DE PIJP", live_refs={"ref-1", "ref-2"})

        self.assertIsNone(match)

    def test_never_matches_a_transaction_we_did_not_import(self):
        """Manual entries and reference-less imports have no financial_id."""
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 4, None)]

        match = find(existing, set(), -12.50, "ALBERT HEIJN 1234", live_refs={"new-1"})

        self.assertIsNone(match)

    def test_ignores_a_different_day(self):
        existing = [txn("a", -250, "CAFE DE PIJP", 4, "old-1")]

        match = find(existing, set(), -2.50, "CAFE DE PIJP", live_refs={"new-1"}, day=5)

        self.assertIsNone(match)

    def test_a_fully_renumbered_day_claims_each_copy_once_and_adds_the_surplus(self):
        """Two coffees imported, bank renumbers, and a third coffee appears."""
        existing = [
            txn("a", -250, "CAFE DE PIJP", 4, "old-1"),
            txn("b", -250, "CAFE DE PIJP", 4, "old-2"),
        ]
        live = {"new-1", "new-2", "new-3"}
        claimed = set()

        results = []
        for _ in range(3):
            match = find(existing, claimed, -2.50, "CAFE DE PIJP", live_refs=live)
            if match is not None:
                claimed.add(str(match.id))
            results.append(match)

        self.assertEqual(results[:2], existing)
        self.assertIsNone(results[2])

    def test_reference_less_lookup_is_unchanged(self):
        """Without live_refs, a copy with a financial_id still qualifies as before."""
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 4, "ref-1")]

        match = _find_imported_duplicate(
            existing, set(), datetime.date(2026, 10, 4), -12.50, "ALBERT HEIJN 1234"
        )

        self.assertIs(match, existing[0])



def day(n):
    return datetime.date(2026, 10, n)


def fetch_of(*rows):
    """rows: (day, euros, payee[, ref]) as the bank sends them in this fetch."""
    return FetchedBookings([(day(r[0]), r[1], r[2], r[3] if len(r) > 3 else None) for r in rows])


class DateCorrectedReferenceTest(unittest.TestCase):
    """Enable Banking builds entry_reference from the booking date for banks with
    no IDs of their own, so a bank correcting a booking date sends a new
    reference on a new day (their November 2026 changelog)."""

    def match(self, existing, fetched, booking_day, amount, payee, claimed=None, live=None):
        return _find_imported_duplicate(
            existing, claimed if claimed is not None else set(), day(booking_day), amount, payee,
            live_refs=live if live is not None else {"new-1"}, fetched=fetched,
        )

    def test_matches_a_copy_the_bank_moved_to_the_next_day(self):
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 4, "old-1")]
        fetched = fetch_of((3, -12.50, "OTHER"), (5, -12.50, "ALBERT HEIJN 1234"))

        self.assertIs(self.match(existing, fetched, 5, -12.50, "ALBERT HEIJN 1234"), existing[0])

    def test_matches_a_copy_the_bank_moved_back_a_day(self):
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 5, "old-1")]
        fetched = fetch_of((2, -1.00, "OTHER"), (4, -12.50, "ALBERT HEIJN 1234"))

        self.assertIs(self.match(existing, fetched, 4, -12.50, "ALBERT HEIJN 1234"), existing[0])

    def test_ignores_a_copy_more_than_three_days_away(self):
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 1, "old-1")]
        fetched = fetch_of((1, -1.00, "OTHER"), (5, -12.50, "ALBERT HEIJN 1234"))

        self.assertIsNone(self.match(existing, fetched, 5, -12.50, "ALBERT HEIJN 1234"))

    def test_ignores_a_copy_from_before_the_fetch_reached(self):
        """Yesterday's coffee is missing from the fetch only because the fetch
        started today: today's coffee is a new purchase."""
        existing = [txn("a", -250, "CAFE DE PIJP", 3, "old-1")]
        fetched = fetch_of((4, -2.50, "CAFE DE PIJP"))

        self.assertIsNone(self.match(existing, fetched, 4, -2.50, "CAFE DE PIJP"))

    def test_ignores_a_copy_whose_own_day_still_has_its_booking(self):
        """A bank renumbering every fetch (Bankinter PT) sends Monday's coffee
        back on Monday: Tuesday's coffee must not take Monday's copy."""
        existing = [txn("a", -250, "CAFE DE PIJP", 4, "old-1")]
        fetched = fetch_of((4, -2.50, "CAFE DE PIJP"), (5, -2.50, "CAFE DE PIJP"))

        self.assertIsNone(self.match(existing, fetched, 5, -2.50, "CAFE DE PIJP",
                                     live={"new-1", "new-2"}))
        self.assertIs(self.match(existing, fetched, 4, -2.50, "CAFE DE PIJP",
                                 live={"new-1", "new-2"}), existing[0])

    def test_prefers_the_same_day_copy(self):
        existing = [
            txn("a", -250, "CAFE DE PIJP", 4, "old-1"),
            txn("b", -250, "CAFE DE PIJP", 5, "old-2"),
        ]
        fetched = fetch_of((3, -1.00, "OTHER"), (5, -2.50, "CAFE DE PIJP"))

        self.assertIs(self.match(existing, fetched, 5, -2.50, "CAFE DE PIJP"), existing[1])

    def test_still_never_takes_a_copy_whose_reference_is_sent(self):
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 4, "ref-1")]
        fetched = fetch_of((3, -1.00, "OTHER"), (4, -12.50, "ALBERT HEIJN 1234", "ref-1"),
                           (5, -12.50, "ALBERT HEIJN 1234", "new-1"))

        self.assertIsNone(self.match(existing, fetched, 5, -12.50, "ALBERT HEIJN 1234",
                                     live={"ref-1", "new-1"}))

    def test_a_reference_handed_to_another_booking_no_longer_protects_the_copy(self):
        """Position-built references: the bank moved the first booking of the
        4th to the 5th, so the 4th's other booking now carries its reference."""
        existing = [txn("a", -1250, "ICA MAXI", 4, "20261004-1")]
        fetched = fetch_of((4, -3.00, "PRESSBYRAN", "20261004-1"),
                           (5, -12.50, "ICA MAXI", "20261005-1"))

        self.assertIs(self.match(existing, fetched, 5, -12.50, "ICA MAXI",
                                 live={"20261004-1", "20261005-1"}), existing[0])

    def test_ignores_a_pending_copy_on_another_day(self):
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 4, "old-1")]
        existing[0].cleared = False
        fetched = fetch_of((3, -1.00, "OTHER"), (5, -12.50, "ALBERT HEIJN 1234"))

        self.assertIsNone(self.match(existing, fetched, 5, -12.50, "ALBERT HEIJN 1234"))

    def test_ignores_a_split_copy_on_another_day(self):
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 4, "old-1")]
        existing[0].is_parent = 1
        fetched = fetch_of((3, -1.00, "OTHER"), (5, -12.50, "ALBERT HEIJN 1234"))

        self.assertIsNone(self.match(existing, fetched, 5, -12.50, "ALBERT HEIJN 1234"))

    def test_without_a_fetch_the_window_stays_one_day(self):
        existing = [txn("a", -1250, "ALBERT HEIJN 1234", 4, "old-1")]

        self.assertIsNone(self.match(existing, None, 5, -12.50, "ALBERT HEIJN 1234"))


if __name__ == "__main__":
    unittest.main()

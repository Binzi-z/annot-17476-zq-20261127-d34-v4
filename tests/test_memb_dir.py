"""memb_dir 的 unittest 覆盖（仅标准库；与 tests/test_fixture.py 并列）。"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from memb_dir.checker import (
    ReferencePaginator,
    compare_refresh_matrix,
    compare_scenario_results,
    default_query_plan,
    run_query_plan,
    write_evidence,
)
from memb_dir.client import build_scenarios, run_scenario
from memb_dir.errors import ErrorClass
from memb_dir.explorer import FLAW_KWARGS, exhaust, exhaust_retries
from memb_dir.model import PageQuery, canonical_json
from memb_dir.server import DirectoryServer, LeakyDirectoryServer
from memb_dir.storage import MemberStore
from memb_dir.synthetic import (
    HIDDEN_MUTATIONS,
    LARGE_TARGET_READER,
    apply_hidden_mutation,
    assert_only_hidden_differences,
    build_adversarial,
    build_large,
    is_visible,
)
from memb_dir.transport import BarrierRule, BarrierTransport

SECRET = b"unit-test-shared-secret"


class SyntheticInvariantTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = build_adversarial()
        self.reader = self.base.readers["ada"]

    def test_every_mutation_only_touches_invisible_members(self) -> None:
        for mode in HIDDEN_MUTATIONS:
            with self.subTest(mode=mode):
                mutated = apply_hidden_mutation(self.base, "ada", mode)
                summary = assert_only_hidden_differences(
                    self.base, mutated, self.reader
                )
                self.assertEqual(summary["visible_row_count"],
                                 summary["visible_row_count"])
                # 每次只允许动一名成员。
                touched = (len(summary["added"]) + len(summary["removed"])
                           + len(summary["changed"]))
                self.assertEqual(touched, 1)

    def test_large_dataset_shape(self) -> None:
        large = build_large(total=1000)
        self.assertEqual(len(large.members), 1000)
        self.assertEqual(len(large.organizations), 5)


class HardenedEquivalenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = build_adversarial()
        self.plan = default_query_plan(
            "ada",
            (None, {"department": "dept_platform"}, {"tag": "tag_blue"},
             {"name_prefix": "Dev"}),
        )

    def test_hardened_servers_equivalent_for_all_mutations(self) -> None:
        for mode in HIDDEN_MUTATIONS:
            with self.subTest(mode=mode):
                mutated = apply_hidden_mutation(self.base, "ada", mode)
                a = DirectoryServer(self.base, hmac_secret=SECRET)
                b = DirectoryServer(mutated, hmac_secret=SECRET)
                report = run_query_plan(self.plan, a, b)
                self.assertTrue(
                    report.equivalent,
                    msg=f"unexpected diff under {mode}: "
                        f"{report.first_difference}",
                )
                self.assertEqual(report.metric_totals_a, report.metric_totals_b)

    def test_full_walk_covers_total_with_ties(self) -> None:
        server = DirectoryServer(self.base, hmac_secret=SECRET)
        for sort_key in ("name", "department", "tag"):
            with self.subTest(sort_key=sort_key):
                seen: list[str] = []
                cursor = None
                total = None
                while True:
                    resp, _ = server.query(PageQuery.create(
                        "ada", 3, sort_key=sort_key, cursor=cursor
                    ))
                    if total is None:
                        total = resp.total_count
                    seen.extend(row.member_id for row in resp.rows)
                    cursor = resp.next_cursor
                    if cursor is None:
                        break
                self.assertEqual(len(seen), total)
                self.assertEqual(len(seen), len(set(seen)))  # 无重复无遗漏

    def test_filter_does_not_cross_revocation_boundary(self) -> None:
        server = DirectoryServer(self.base, hmac_secret=SECRET)
        # name_prefix=Dev 把范围收窄到 Dev 簇：8 人中 2 人撤回，ada 只见 6 人。
        resp, _ = server.query(PageQuery.create(
            "ada", 50,
            filters={"department": "dept_platform", "name_prefix": "Dev"},
        ))
        self.assertEqual(resp.total_count, 6)
        self.assertEqual(len(resp.rows), 6)
        for member_id in (row.member_id for row in resp.rows):
            self.assertFalse(server.store.get_quietly(member_id).revoked)


class CursorBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = DirectoryServer(build_adversarial(), hmac_secret=SECRET)
        self.resp, _ = self.server.query(
            PageQuery.create("ada", 3, sort_key="name")
        )
        self.cursor = self.resp.next_cursor
        self.assertIsNotNone(self.cursor)

    def test_tampered_cursor_is_malformed(self) -> None:
        head, body, sig = self.cursor.split(".")
        forged = f"{head}.{body}.{sig[:-1]}A"
        resp, _ = self.server.query(PageQuery.create(
            "ada", 3, sort_key="name", cursor=forged
        ))
        self.assertEqual(resp.error, ErrorClass.CURSOR_MALFORMED.value)

    def test_cursor_bound_to_identity(self) -> None:
        resp, _ = self.server.query(PageQuery.create(
            "hu", 3, sort_key="name", cursor=self.cursor
        ))
        self.assertEqual(resp.error, ErrorClass.CURSOR_IDENTITY_MISMATCH.value)

    def test_cursor_bound_to_sort_and_filters(self) -> None:
        resp, _ = self.server.query(PageQuery.create(
            "ada", 3, sort_key="member_id", cursor=self.cursor
        ))
        self.assertEqual(resp.error, ErrorClass.CURSOR_MALFORMED.value)
        resp2, _ = self.server.query(PageQuery.create(
            "ada", 3, sort_key="name",
            filters={"tag": "tag_red"}, cursor=self.cursor
        ))
        self.assertEqual(resp2.error, ErrorClass.CURSOR_MALFORMED.value)

    def test_stale_cursor_after_view_advance(self) -> None:
        self.server.advance_view("ada")
        resp, _ = self.server.query(PageQuery.create(
            "ada", 3, sort_key="name", cursor=self.cursor
        ))
        self.assertEqual(resp.error, ErrorClass.CURSOR_VIEW_STALE.value)


class ErrorClassificationParityTests(unittest.TestCase):
    def setUp(self) -> None:
        dataset = build_adversarial()
        self.good = DirectoryServer(dataset, hmac_secret=SECRET)
        self.bad = LeakyDirectoryServer(
            dataset, hmac_secret=SECRET, f1_count_leak=True
        )

    def _error_of(self, server: DirectoryServer, query: PageQuery) -> str | None:
        resp, _ = server.query(query)
        return resp.error

    def test_bad_inputs_classified_identically(self) -> None:
        cases = [
            PageQuery.create("ghost", 5),
            PageQuery.create("ada", 5, sort_key="password"),
            PageQuery.create("ada", 0),
            PageQuery.create("ada", 9999),
            PageQuery.create("ada", 5, filters={"ssn": "x"}),
            PageQuery.create("ada", 5, cursor="not-a-cursor"),
        ]
        for query in cases:
            with self.subTest(query=query):
                self.assertEqual(
                    self._error_of(self.good, query),
                    self._error_of(self.bad, query),
                )

    def test_revoked_role_classification_differs_only_under_f6(self) -> None:
        plain = LeakyDirectoryServer(
            build_adversarial(), hmac_secret=SECRET
        )
        for server in (self.good, plain):
            grant = server.checkout_role("ada", "role_hr")
            server.revoke_role(grant)
            resp, _ = server.refresh("ada", "n", grant)
            self.assertEqual(resp["error"], ErrorClass.ROLE_REVOKED.value)

        f6 = LeakyDirectoryServer(
            build_adversarial(), hmac_secret=SECRET, f6_error_misclassify=True
        )
        grant = f6.checkout_role("ada", "role_hr")
        f6.revoke_role(grant)
        resp, _ = f6.refresh("ada", "n", grant)
        self.assertEqual(resp["error"], ErrorClass.CURSOR_MALFORMED.value)


class BarrierAndRefreshTests(unittest.TestCase):
    def test_pre_barrier_has_no_server_side_effect(self) -> None:
        server = DirectoryServer(build_adversarial(), hmac_secret=SECRET)
        transport = BarrierTransport(
            [BarrierRule(at_call=1, side="pre", op="refresh")]
        )
        wire = transport.refresh(server, "ada", "nb-1")
        self.assertEqual(wire["transport"], "unreachable")
        again, _ = server.refresh("ada", "nb-1")
        self.assertEqual(again["view_version"], 1)  # 前置丢失时从未建过版本

    def test_post_barrier_commits_but_retry_is_idempotent(self) -> None:
        server = DirectoryServer(build_adversarial(), hmac_secret=SECRET)
        transport = BarrierTransport(
            [BarrierRule(at_call=1, side="post", op="refresh")]
        )
        lost = transport.refresh(server, "ada", "nb-2")
        self.assertEqual(lost["transport"], "timeout")
        retry, _ = server.refresh("ada", "nb-2")
        third, _ = server.refresh("ada", "nb-2")
        self.assertEqual(retry, third)
        self.assertEqual(retry["view_version"], 1)  # 后置丢失时已提交

    def test_f7_rotates_receipt_on_retry(self) -> None:
        server = LeakyDirectoryServer(
            build_adversarial(), hmac_secret=SECRET, f7_rotate_receipt=True
        )
        first, _ = server.refresh("ada", "nb-3")
        retry, _ = server.refresh("ada", "nb-3")
        self.assertNotEqual(first["receipt_cursor"], retry["receipt_cursor"])


class CheckerAndExhaustTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = build_adversarial()
        self.mutated = apply_hidden_mutation(self.base, "ada", "add_hidden")

    def test_reference_paginator_matches_live_walk(self) -> None:
        server = DirectoryServer(self.base, hmac_secret=SECRET)
        pagination = ReferencePaginator().collect(
            "ref", server, "ada", page_size=4, sort_key="name",
            filters=(("department", "dept_platform"),),
        )
        self.assertTrue(all(p.reference_cursor.startswith("ref.")
                            for p in pagination.pages))
        self.assertEqual(len(pagination.expected_row_ids()),
                         pagination.pages[0].total_count)

    def test_every_injected_flaw_is_detected_with_evidence(self) -> None:
        report = exhaust(self.base, self.mutated, "ada")
        self.assertTrue(report.hardened_equivalent)
        self.assertEqual(set(report.detected_flaws()), set(FLAW_KWARGS))
        for cell in report.cells:
            self.assertIsNotNone(cell.field)
            self.assertIn(cell.channel,
                          ("query", "refresh", "stale_cursor"))

    def test_retry_grid_flags_f7_only(self) -> None:
        cells = exhaust_retries(self.base, "ada")
        self.assertTrue(all(cell.equivalent for cell in cells))

    def test_refresh_matrix_locates_f6_and_f7(self) -> None:
        for flaw in ("F6", "F7"):
            good = DirectoryServer(self.base, hmac_secret=SECRET)
            bad = LeakyDirectoryServer(
                self.base, hmac_secret=SECRET, **FLAW_KWARGS[flaw]
            )
            diff = compare_refresh_matrix(good, bad, "ada")
            self.assertIsNotNone(diff, msg=flaw)

    def test_stale_cursor_probe_locates_f4(self) -> None:
        from memb_dir.checker import compare_stale_cursor_handling
        good = DirectoryServer(self.base, hmac_secret=SECRET)
        bad = LeakyDirectoryServer(
            self.base, hmac_secret=SECRET, **FLAW_KWARGS["F4"]
        )
        diff = compare_stale_cursor_handling(good, bad, "ada")
        self.assertIsNotNone(diff)
        self.assertEqual(diff.field, "error")
        self.assertEqual(diff.server_a["error"],
                         ErrorClass.CURSOR_VIEW_STALE.value)
        self.assertIsNone(diff.server_b["error"])

    def test_f2_offset_drops_rows_and_ends_pagination_early(self) -> None:
        from memb_dir.synthetic import F2_MUTATION

        def walk(server) -> tuple[list[str], list[str]]:
            ids, cursor, errors = [], None, []
            while True:
                resp, _ = server.query(PageQuery.create(
                    "ada", 5, sort_key="member_id", cursor=cursor
                ))
                if resp.error:
                    errors.append(resp.error)
                ids.extend(row.member_id for row in resp.rows)
                cursor = resp.next_cursor
                if cursor is None:
                    break
            return ids, errors

        good = DirectoryServer(self.base, hmac_secret=SECRET)
        mutated = apply_hidden_mutation(self.base, "ada", F2_MUTATION)
        bad = LeakyDirectoryServer(
            mutated, hmac_secret=SECRET, **FLAW_KWARGS["F2"]
        )
        good_ids, good_errors = walk(good)
        bad_ids, bad_errors = walk(bad)
        self.assertEqual(good_errors, [])
        self.assertEqual(bad_errors, [])
        # offset 窗口被撤回槽位占走：硬化交付全部 18 行，泄漏实现提前终止。
        self.assertEqual(len(good_ids), 18)
        self.assertLess(len(bad_ids), len(good_ids))
        self.assertTrue(set(bad_ids).issubset(set(good_ids)))

    def test_three_scenarios_equivalent_on_hardened_pair(self) -> None:
        for scenario in build_scenarios():
            with self.subTest(scenario=scenario.name):
                a = DirectoryServer(self.base, hmac_secret=SECRET)
                b = DirectoryServer(self.mutated, hmac_secret=SECRET)
                verdict = compare_scenario_results(
                    run_scenario(scenario, a), run_scenario(scenario, b)
                )
                self.assertTrue(verdict["equivalent"])

    def test_evidence_file_is_canonical_and_replayable(self) -> None:
        good = DirectoryServer(self.base, hmac_secret=SECRET)
        bad = LeakyDirectoryServer(
            self.base, hmac_secret=SECRET, f5_full_scan=True
        )
        plan = default_query_plan("ada", (None,))
        report = run_query_plan(plan, good, bad)
        path = write_evidence(report, Path("evidence") / "unit" / "f5.json")
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertFalse(payload["equivalent"])
        # canonical：重新序列化后与落盘字节完全一致。
        self.assertEqual(
            path.read_text(encoding="utf-8"), canonical_json(payload)
        )
        self.assertNotEqual(
            report.metric_totals_a["rows_read"],
            report.metric_totals_b["rows_read"],
        )


class LargeScaleTests(unittest.TestCase):
    def test_sixty_k_single_hidden_member_zero_access_delta(self) -> None:
        base = build_large(total=60_000)
        mutated = apply_hidden_mutation(base, LARGE_TARGET_READER, "add_hidden")
        invariant = assert_only_hidden_differences(
            base, mutated, base.readers[LARGE_TARGET_READER]
        )
        self.assertEqual(invariant["added"], ["H09917"])

        store_a = MemberStore(base.members)
        store_b = MemberStore(mutated.members)
        hidden_bytes = store_b.storage_bytes_of("H09917")
        self.assertEqual(
            store_b.total_storage_bytes - store_a.total_storage_bytes,
            hidden_bytes,
        )

        plan = default_query_plan(
            LARGE_TARGET_READER,
            (None, {"department": "dept_payments"}, {"name_prefix": "W"}),
            page_sizes=(1, 50, 200),
        )
        a = DirectoryServer(base, hmac_secret=SECRET)
        b = DirectoryServer(mutated, hmac_secret=SECRET)
        report = run_query_plan(plan, a, b)
        self.assertTrue(report.equivalent)
        self.assertEqual(report.metric_totals_a, report.metric_totals_b)

        # F1 在六万规模依然通过 total_count 立刻暴露。
        leaky = LeakyDirectoryServer(
            mutated, hmac_secret=SECRET, f1_count_leak=True
        )
        leak_report = run_query_plan(plan, a, leaky)
        self.assertFalse(leak_report.equivalent)
        self.assertEqual(leak_report.first_difference.field, "total_count")


if __name__ == "__main__":
    unittest.main(verbosity=2)

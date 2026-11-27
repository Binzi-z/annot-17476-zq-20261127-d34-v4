"""命令行编排：两种合成目录、三个场景、检查器、穷举与六万条实验。

用法（Windows Python 3.12，仅标准库）
====================================
python -m memb_dir.run_demo all            # 完整实验（默认）
python -m memb_dir.run_demo small          # 仅对抗小目录
python -m memb_dir.run_demo large          # 仅六万条多机构实验
python -m memb_dir.run_demo replay <证据>  # 重放证据文件里的最早差异查询

所有产物落在 evidence/ 与 reports/ 下，均为 canonical JSON，可 diff、可重放。
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .checker import (
    ReferencePaginator,
    compare_scenario_results,
    default_query_plan,
    run_query_plan,
    write_evidence,
)
from .client import build_scenarios, run_scenario
from .explorer import exhaust, exhaust_retries
from .model import PageQuery, canonical_json
from .server import DirectoryServer, LeakyDirectoryServer
from .storage import MemberStore
from .synthetic import (
    HIDDEN_MUTATIONS,
    LARGE_TARGET_READER,
    apply_hidden_mutation,
    assert_only_hidden_differences,
    build_adversarial,
    build_large,
)

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"
REPORTS = ROOT / "reports"
SHARED_SECRET = b"demo-shared-hmac-secret-v1"


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(canonical_json(payload), encoding="utf-8")
    return path


def _new_servers(dataset_a, dataset_b):  # noqa: ANN001
    return (
        DirectoryServer(dataset_a, hmac_secret=SHARED_SECRET),
        DirectoryServer(dataset_b, hmac_secret=SHARED_SECRET),
    )


# --------------------------------------------------------------------------- #
# 第 1 部分：对抗小目录
# --------------------------------------------------------------------------- #

def run_small() -> dict[str, Any]:
    started = time.perf_counter()
    base = build_adversarial()
    reader_id = "ada"
    summary: dict[str, Any] = {"stage": "adversarial_small", "mutations": {}}

    for mode in HIDDEN_MUTATIONS:
        mutated = apply_hidden_mutation(base, reader_id, mode)
        invariant = assert_only_hidden_differences(
            base, mutated, base.readers[reader_id]
        )
        server_a, server_b = _new_servers(base, mutated)

        plan = default_query_plan(
            reader_id,
            (
                None,
                {"department": "dept_platform"},
                {"tag": "tag_blue"},
                {"name_prefix": "Dev"},
            ),
        )
        report = run_query_plan(plan, server_a, server_b)
        evidence_path = write_evidence(
            report, EVIDENCE / "small" / f"hardened_ab_{mode}.json"
        )
        summary["mutations"][mode] = {
            "invariant": invariant,
            "equivalent": report.equivalent,
            "compared_calls": report.compared,
            "metric_totals_a": report.metric_totals_a,
            "metric_totals_b": report.metric_totals_b,
            "evidence": str(evidence_path.relative_to(ROOT)),
        }

    # 参考分页：检查器独立从可见结果重建序列与参考游标。
    ref_server = DirectoryServer(base, hmac_secret=SHARED_SECRET)
    paginator = ReferencePaginator()
    pagination = paginator.collect(
        "reference", ref_server, reader_id, page_size=4, sort_key="name",
        filters=(("department", "dept_platform"),),
    )
    _write_json(EVIDENCE / "small" / "reference_pagination.json", {
        "reader_id": reader_id,
        "pages": [
            {
                "position": page.position,
                "expectation": page.expectation(),
                "reference_cursor": page.reference_cursor,
            }
            for page in pagination.pages
        ],
    })
    summary["reference"] = {
        "page_count": len(pagination.pages),
        "row_count": len(pagination.expected_row_ids()),
    }

    # 三个屏障场景在硬化 A/B 上必须等价。
    scenario_summary: dict[str, Any] = {}
    for scenario in build_scenarios():
        server_a, server_b = _new_servers(
            base, apply_hidden_mutation(base, reader_id, "add_hidden")
        )
        result_a = run_scenario(scenario, server_a)
        result_b = run_scenario(scenario, server_b)
        verdict = compare_scenario_results(result_a, result_b)
        _write_json(
            EVIDENCE / "small" / f"scenario_{scenario.name}.json",
            {"verdict": verdict,
             "result_a": result_a, "result_b": result_b},
        )
        scenario_summary[scenario.name] = verdict
    summary["scenarios"] = scenario_summary

    # 小模型穷举：F1..F7 全部应被检查器定位到最早差异。
    exhaust_report = exhaust(base, apply_hidden_mutation(base, reader_id,
                                                        "add_hidden"),
                             reader_id)
    retry_cells = exhaust_retries(base, reader_id)
    _write_json(EVIDENCE / "small" / "exhaustive.json", {
        "grid_size": exhaust_report.grid_size,
        "hardened_equivalent": exhaust_report.hardened_equivalent,
        "cells": [asdict(cell) for cell in exhaust_report.cells],
        "reference_row_identity": exhaust_report.reference_row_identity,
        "retries": [asdict(cell) for cell in retry_cells],
    })
    summary["exhaustive"] = {
        "grid_size": exhaust_report.grid_size,
        "detected_flaws": exhaust_report.detected_flaws(),
        "retry_equivalent": all(cell.equivalent for cell in retry_cells),
    }

    # 逐缺陷生成独立证据文件（可重放）。
    flaw_evidence: dict[str, str] = {}
    from .checker import compare_refresh_matrix, compare_stale_cursor_handling
    from .explorer import FLAW_KWARGS
    plan = default_query_plan(
        reader_id,
        (None, {"department": "dept_platform"}, {"tag": "tag_blue"},
         {"name_prefix": "Dev"}),
    )
    for flaw, kwargs in FLAW_KWARGS.items():
        good = DirectoryServer(base, hmac_secret=SHARED_SECRET)
        if flaw == "F2":
            # offset 行挤位需要“在角色索引占槽、但不进视图”的撤回型隐藏行。
            from .synthetic import F2_MUTATION
            bad = LeakyDirectoryServer(
                apply_hidden_mutation(base, reader_id, F2_MUTATION),
                hmac_secret=SHARED_SECRET, **kwargs,
            )
        else:
            bad = LeakyDirectoryServer(base, hmac_secret=SHARED_SECRET, **kwargs)
        path = EVIDENCE / "small" / f"flaw_{flaw}.json"
        if flaw in ("F6", "F7"):
            diff = compare_refresh_matrix(good, bad, reader_id)
            _write_json(path, {
                "equivalent": diff is None,
                "channel": "refresh",
                "server_a": good.label,
                "server_b": bad.label,
                "first_difference": diff.as_evidence() if diff else None,
            })
        elif flaw == "F4":
            diff = compare_stale_cursor_handling(good, bad, reader_id)
            _write_json(path, {
                "equivalent": diff is None,
                "channel": "stale_cursor",
                "server_a": good.label,
                "server_b": bad.label,
                "first_difference": diff.as_evidence() if diff else None,
            })
        else:
            report = run_query_plan(plan, good, bad)
            write_evidence(report, path)
        flaw_evidence[flaw] = str(path.relative_to(ROOT))
    summary["flaw_evidence"] = flaw_evidence
    summary["elapsed_seconds"] = round(time.perf_counter() - started, 4)
    return summary


# --------------------------------------------------------------------------- #
# 第 2 部分：六万条多机构，只变一名隐藏人
# --------------------------------------------------------------------------- #

def run_large(total: int = 60_000) -> dict[str, Any]:
    started = time.perf_counter()
    base = build_large(total=total)
    reader_id = LARGE_TARGET_READER
    summary: dict[str, Any] = {
        "stage": "large_multi_org",
        "requested_total": total,
        "actual_total": len(base.members),
        "organizations": list(base.organizations),
        "mutation_modes": {},
    }

    for mode in HIDDEN_MUTATIONS:
        mutated = apply_hidden_mutation(base, reader_id, mode)
        invariant = assert_only_hidden_differences(
            base, mutated, base.readers[reader_id]
        )

        store_a = MemberStore(base.members)
        store_b = MemberStore(mutated.members)
        storage_delta = store_b.total_storage_bytes - store_a.total_storage_bytes
        changed_ids = set(invariant["added"]) | set(invariant["removed"]) | set(
            invariant["changed"]
        )
        changed_bytes = 0
        for member_id in changed_ids:
            if member_id in store_a._members:
                changed_bytes -= store_a.storage_bytes_of(member_id)
            if member_id in store_b._members:
                changed_bytes += store_b.storage_bytes_of(member_id)

        server_a, server_b = _new_servers(base, mutated)
        plan = default_query_plan(
            reader_id,
            (None, {"department": "dept_payments"}, {"tag": "tag_red"},
             {"name_prefix": "W"}),
            page_sizes=(1, 10, 50, 200),
        )
        report = run_query_plan(plan, server_a, server_b)
        evidence_path = write_evidence(
            report, EVIDENCE / "large" / f"hardened_ab_{mode}.json"
        )

        # 同计划在泄漏变体上跑一遍，证明检查器在六万规模仍能定位差异。
        leaky = LeakyDirectoryServer(
            mutated, hmac_secret=SHARED_SECRET, f1_count_leak=True
        )
        good = DirectoryServer(base, hmac_secret=SHARED_SECRET)
        leak_report = run_query_plan(plan, good, leaky)
        leak_path = write_evidence(
            leak_report, EVIDENCE / "large" / f"flaw_F1_{mode}.json"
        )

        summary["mutation_modes"][mode] = {
            "invariant": invariant,
            "storage": {
                "total_bytes_a": store_a.total_storage_bytes,
                "total_bytes_b": store_b.total_storage_bytes,
                "delta_bytes": storage_delta,
                "changed_record_bytes": changed_bytes,
            },
            "hardened_equivalent": report.equivalent,
            "compared_calls": report.compared,
            "metric_totals_a": report.metric_totals_a,
            "metric_totals_b": report.metric_totals_b,
            "access_delta": {
                key: report.metric_totals_b.get(key, 0)
                - report.metric_totals_a.get(key, 0)
                for key in report.metric_totals_a
            },
            "leak_detected": leak_report.first_difference is not None,
            "leak_first_field": (
                leak_report.first_difference.field
                if leak_report.first_difference else None
            ),
            "evidence": str(evidence_path.relative_to(ROOT)),
            "leak_evidence": str(leak_path.relative_to(ROOT)),
        }

    summary["elapsed_seconds"] = round(time.perf_counter() - started, 4)
    return summary


# --------------------------------------------------------------------------- #
# 证据重放
# --------------------------------------------------------------------------- #

def replay(evidence_path: Path) -> dict[str, Any]:
    payload = json.loads(
        evidence_path.read_text(encoding="utf-8")
    )
    first = payload.get("first_difference")
    if first is None:
        return {"replayed": True, "note": "evidence records equivalence; "
                                          "nothing divergent to replay"}

    # 证据里保存了完整公开请求；用对抗目录重建两台服务器后精确重放。
    base = build_adversarial()
    request = first["request"]
    good = DirectoryServer(base, hmac_secret=SHARED_SECRET)
    flaw = evidence_path.stem.replace("flaw_", "")
    from .explorer import FLAW_KWARGS
    kwargs = FLAW_KWARGS.get(flaw, {})
    if flaw == "F2":
        # 与取证时一致：offset 变体跑在含撤回型隐藏槽位的 B 目录上。
        from .synthetic import F2_MUTATION
        bad_dataset = apply_hidden_mutation(base, request["reader_id"],
                                            F2_MUTATION)
    else:
        bad_dataset = base
    bad = LeakyDirectoryServer(bad_dataset, hmac_secret=SHARED_SECRET, **kwargs)

    if payload.get("channel") == "stale_cursor":
        # F4：先各自取首页游标，成对发布视图，再用发布前的旧游标续查。
        q = PageQuery.create(
            request["reader_id"], request["page_size"],
            request["sort_key"],
            {pair[0]: pair[1] for pair in request["filters"]},
        )
        cursor_a = good.query(q)[0].next_cursor
        cursor_b = bad.query(q)[0].next_cursor
        good.advance_view(request["reader_id"])
        bad.advance_view(request["reader_id"])
        wire_a = good.query(
            PageQuery.create(request["reader_id"], request["page_size"],
                             request["sort_key"],
                             {pair[0]: pair[1]
                              for pair in request["filters"]},
                             cursor=cursor_a)
        )[0].as_wire()
        wire_b = bad.query(
            PageQuery.create(request["reader_id"], request["page_size"],
                             request["sort_key"],
                             {pair[0]: pair[1]
                              for pair in request["filters"]},
                             cursor=cursor_b)
        )[0].as_wire()
        return {
            "replayed": True,
            "evidence": str(evidence_path),
            "channel": "stale_cursor",
            "case": first.get("case"),
            "field": first["field"],
            "replay_a": wire_a,
            "replay_b": wire_b,
            "still_diverges": wire_a != wire_b,
        }

    if payload.get("channel") == "refresh" or "nonce" in request:
        # refresh 通道（F6/F7）：按证据里的 case 重放完整序列；F7 的旋转
        # 只在同 nonce 重试时出现，F6 的分类差异在带撤回 grant 的调用上。
        case = first.get("case", "")
        grant_id_good = grant_id_bad = None
        if request.get("grant_id"):
            grant_id_good = good.checkout_role(request["reader_id"], "role_hr")
            grant_id_bad = bad.checkout_role(request["reader_id"], "role_hr")
            good.revoke_role(grant_id_good)
            bad.revoke_role(grant_id_bad)

        calls = [request["nonce"]]
        if case in ("retry", "retry_again", "revoked_grant_retry",
                    "post_barrier_retry"):
            calls.append(request["nonce"])  # 同 nonce 重试，触发幂等/旋转路径
        sequence_a = [
            good.refresh(request["reader_id"], nonce, grant_id_good)[0]
            for nonce in calls
        ]
        sequence_b = [
            bad.refresh(request["reader_id"], nonce, grant_id_bad)[0]
            for nonce in calls
        ]
        diverges = sequence_a != sequence_b
        return {
            "replayed": True,
            "evidence": str(evidence_path),
            "channel": "refresh",
            "case": case,
            "field": first["field"],
            "replay_a": sequence_a,
            "replay_b": sequence_b,
            "still_diverges": diverges,
        }

    query = PageQuery.create(
        request["reader_id"], request["page_size"], request["sort_key"],
        {pair[0]: pair[1] for pair in request["filters"]},
    )
    resp_a, metrics_a = good.query(query)
    resp_b, metrics_b = bad.query(query)
    wire_a = resp_a.as_wire()
    wire_b = resp_b.as_wire()
    # 公开响应与计量一起重放 —— F2/F5 的差异只存在于侧通道计量里。
    diverges = (wire_a != wire_b) or (
        asdict(metrics_a) != asdict(metrics_b)
    )
    return {
        "replayed": True,
        "evidence": str(evidence_path),
        "plan_name": first["plan_name"],
        "field": first["field"],
        "replay_a": wire_a,
        "replay_b": wire_b,
        "metrics_a": asdict(metrics_a),
        "metrics_b": asdict(metrics_b),
        "still_diverges": diverges,
    }


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="敏感成员目录离线模拟")
    parser.add_argument(
        "command", nargs="?", default="all",
        choices=("all", "small", "large", "replay"),
    )
    parser.add_argument("evidence", nargs="?", help="replay 子命令的证据路径")
    parser.add_argument("--large-total", type=int, default=60_000)
    args = parser.parse_args(argv)

    if args.command == "replay":
        if not args.evidence:
            parser.error("replay 需要证据文件路径")
        result = replay(Path(args.evidence))
        print(canonical_json(result))
        return 0

    report: dict[str, Any] = {"tool": "memb_dir", "python": sys.version.split()[0]}
    if args.command in ("all", "small"):
        report["small"] = run_small()
    if args.command in ("all", "large"):
        report["large"] = run_large(args.large_total)

    report_path = _write_json(
        REPORTS / "run_report.json", report
    )
    print(canonical_json(report))
    print(f"\n[report] {report_path.relative_to(ROOT)}", file=sys.stderr)
    print(f"[evidence] {EVIDENCE.relative_to(ROOT)}/", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

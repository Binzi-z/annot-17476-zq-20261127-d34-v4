"""小模型穷举器（确定性、零依赖，不使用任何外部模型）。

"小模型" 指一个刻意收敛的有限状态枚举器：它把页长、并列排序键、过滤条件、
翻页深度与重试次数全部展开成有限组合，逐组重放，回答两个问题：

1. 硬化 A/B（只相差隐藏人）在所有组合下是否完全等价；
2. 每一类注入缺陷（F1..F7）最早在哪个组合暴露、暴露在哪个字段。

穷举规模被刻意压小（对抗目录约 50 条、页长与过滤组合有限），但每个组合
都走真实分页与真实屏障，因此结论可复算、可回放。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .checker import (
    ComparisonReport,
    ReferencePaginator,
    compare_refresh_matrix,
    compare_stale_cursor_handling,
    default_query_plan,
    run_query_plan,
)
from .server import DirectoryServer, LeakyDirectoryServer
from .synthetic import F2_MUTATION, Dataset, apply_hidden_mutation
from .transport import BarrierRule, BarrierTransport

# 穷举网格：边界页长（含 1 和上限内的质数）制造最密的并列切分。
EXHAUSTIVE_PAGE_SIZES: tuple[int, ...] = (1, 2, 3, 5, 8, 13)
EXHAUSTIVE_SORT_KEYS: tuple[str, ...] = (
    "member_id", "name", "department", "tag",
)
# 过滤刻意选在撤回簇与并列簇上 —— “过滤条件越过撤回边界”。
EXHAUSTIVE_FILTERS: tuple[dict[str, str] | None, ...] = (
    None,
    {"department": "dept_platform"},
    {"tag": "tag_blue"},
    {"name_prefix": "Dev"},
    {"name_prefix": "PrefixX"},
)

FLAW_KWARGS: dict[str, dict[str, bool]] = {
    "F1": {"f1_count_leak": True},
    "F2": {"f2_offset_paging": True},
    "F3": {"f3_revoked_leak": True},
    "F4": {"f4_ignore_stale": True},
    "F5": {"f5_full_scan": True},
    "F6": {"f6_error_misclassify": True},
    "F7": {"f7_rotate_receipt": True},
}


@dataclass(slots=True)
class ExhaustCell:
    flaw: str
    detected: bool
    first_seq: int | None
    first_plan: str | None
    field: str | None
    compared: int
    channel: str          # "query" / "refresh" / "stale_cursor"


@dataclass(slots=True)
class ExhaustReport:
    grid_size: int
    hardened_equivalent: bool
    cells: list[ExhaustCell]
    reference_row_identity: dict[str, Any]

    def detected_flaws(self) -> list[str]:
        return [c.flaw for c in self.cells if c.detected]


def build_grid_plan(reader_id: str) -> list:
    return default_query_plan(
        reader_id, EXHAUSTIVE_FILTERS, EXHAUSTIVE_PAGE_SIZES
    )


def _shared_secret() -> bytes:
    # A/B 与泄漏变体共用密钥，保证游标可跨服务器重放（隔离实验仍可各自派生）。
    return b"exhaustive-shared-hmac-secret"


def exhaust(dataset_a: Dataset, dataset_b: Dataset,
            reader_id: str) -> ExhaustReport:
    plan = build_grid_plan(reader_id)

    # 参考分页：独立从可见结果重建期望序列与参考游标。
    reference = ReferencePaginator()
    ref_pagination = reference.collect(
        "reference", DirectoryServer(dataset_a, hmac_secret=_shared_secret()),
        reader_id, page_size=3, sort_key="name",
        filters=(("department", "dept_platform"),),
    )

    hardened_a = DirectoryServer(dataset_a, hmac_secret=_shared_secret())
    hardened_b = DirectoryServer(dataset_b, hmac_secret=_shared_secret())
    hardened_report = run_query_plan(plan, hardened_a, hardened_b)

    cells: list[ExhaustCell] = []
    for flaw, kwargs in FLAW_KWARGS.items():
        good = DirectoryServer(dataset_a, hmac_secret=_shared_secret())
        bad = LeakyDirectoryServer(
            dataset_a, hmac_secret=_shared_secret(), **kwargs
        )
        if flaw in ("F6", "F7"):
            # 这两类缺陷只存在于 refresh / 角色撤回路径。
            diff = compare_refresh_matrix(good, bad, reader_id)
            cells.append(ExhaustCell(
                flaw=flaw,
                detected=diff is not None,
                first_seq=diff.seq if diff else None,
                first_plan=diff.case if diff else None,
                field=diff.field if diff else None,
                compared=1,
                channel="refresh",
            ))
            continue
        if flaw == "F4":
            # F4 只在“视图发布后复用旧游标”时与硬化实现分叉。
            diff = compare_stale_cursor_handling(good, bad, reader_id)
            cells.append(ExhaustCell(
                flaw=flaw,
                detected=diff is not None,
                first_seq=diff.seq if diff else None,
                first_plan=diff.case if diff else None,
                field=diff.field if diff else None,
                compared=1,
                channel="stale_cursor",
            ))
            continue

        if flaw == "F2":
            # F2 的行挤位需要“在角色候选里、但不在可见视图里”的隐藏行：
            # 新增一名带读者角色但已撤回的成员，占角色索引槽位并挤动 offset 窗口。
            bad = LeakyDirectoryServer(
                apply_hidden_mutation(dataset_a, reader_id, F2_MUTATION),
                hmac_secret=_shared_secret(), **kwargs
            )
            report = run_query_plan(plan, good, bad)
            first = report.first_difference
            cells.append(ExhaustCell(
                flaw=flaw,
                detected=first is not None,
                first_seq=first.seq if first else None,
                first_plan=first.plan_name if first else None,
                field=first.field if first else None,
                compared=report.compared,
                channel="query",
            ))
            continue

        report = run_query_plan(plan, good, bad)
        first = report.first_difference
        cells.append(ExhaustCell(
            flaw=flaw,
            detected=first is not None,
            first_seq=first.seq if first else None,
            first_plan=first.plan_name if first else None,
            field=first.field if first else None,
            compared=report.compared,
            channel="query",
        ))

    return ExhaustReport(
        grid_size=len(plan),
        hardened_equivalent=hardened_report.equivalent,
        cells=cells,
        reference_row_identity={
            "page_count": len(ref_pagination.pages),
            "row_ids": ref_pagination.expected_row_ids(),
            "total_of_first_page_query": ref_pagination.pages[0].total_count,
        },
    )


# --------------------------------------------------------------------------- #
# 重试穷举：refresh 回执在不同屏障位置丢失后的等价性
# --------------------------------------------------------------------------- #

@dataclass(slots=True)
class RetryCell:
    scenario: str
    retries: int
    equivalent: bool
    detail: dict[str, Any]


def exhaust_retries(dataset: Dataset, reader_id: str,
                    retry_counts: tuple[int, ...] = (2, 3, 5)) -> list[RetryCell]:
    """后置屏障丢首条回执后，按 N 次同 nonce 重试，比较硬化与 F7 变体。

    N>=2 时检查器至少拿到两张同源回执，才能判断旋转；N=1 只有一张回执，
    任何实现都无法证伪幂等性，因此不纳入本网格。
    """
    out: list[RetryCell] = []
    nonce = "retry-nonce-x"

    for retries in retry_counts:
        good = DirectoryServer(dataset, hmac_secret=_shared_secret())
        bad = LeakyDirectoryServer(
            dataset, hmac_secret=_shared_secret(), f7_rotate_receipt=True
        )

        def drive(server: Any) -> list[dict[str, Any]]:
            transport = BarrierTransport(
                [BarrierRule(at_call=1, side="post", op="refresh")]
            )
            receipts: list[dict[str, Any]] = []
            for _ in range(retries + 1):
                wire = transport.refresh(server, reader_id, nonce)
                if "receipt_cursor" in wire:
                    receipts.append(wire)
            return receipts

        good_receipts = drive(good)
        bad_receipts = drive(bad)
        good_idem = all(item == good_receipts[0] for item in good_receipts)
        bad_idem = all(item == bad_receipts[0] for item in bad_receipts)
        # 期望：硬化恒幂等；F7 出现第二张回执时必然旋转分叉。
        equivalent = good_idem and bad_idem is False and len(bad_receipts) >= 2
        out.append(RetryCell(
            scenario="receipt_lost_refresh",
            retries=retries,
            equivalent=equivalent,
            detail={
                "hardened_idempotent": good_idem,
                "leaky_idempotent": bad_idem,
                "hardened_receipts": len(good_receipts),
                "leaky_receipts": len(bad_receipts),
            },
        ))
    return out

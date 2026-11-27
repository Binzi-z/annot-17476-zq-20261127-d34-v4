"""独立检查器。

检查器只消费公开输入与公开响应（PublicRow / total_count / 游标是否存在 /
错误分类 / 计量），不读取存储、ACL 或服务器内部状态。它做两件事：

1. 参考分页（ReferencePaginator）
   从参考服务器的*可见结果*逐页采集，独立重建期望序列，并为每个位置生成
   “参考游标”——一个不含签名、只描述语义位置的确定性 JSON 令牌。任何服务
   器重放该位置时，都从自己的首页出发重新换取本服务器签发的游标，因此
   参考游标不依赖任何服务器的 HMAC 密钥。

2. 配对比对（compare_servers / run_query_plan）
   对两台服务器重放完全相同的查询计划，逐调用比较规范化后的响应与计量，
   返回*最早*出现差异的查询，并把请求、双侧响应、传输日志、参考期望一起
   写入可重放证据（canonical JSON，逐字节稳定）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import (
    PageQuery,
    canonical_json,
)
from .transport import BarrierTransport


# --------------------------------------------------------------------------- #
# 响应规范化：把不透明游标折叠成“是否存在 + 语义位置”，其余逐字保留
# --------------------------------------------------------------------------- #

def normalize_wire(wire: dict[str, Any]) -> dict[str, Any]:
    out = dict(wire)
    if "next_cursor" in out:
        out["next_cursor"] = {"present": out["next_cursor"] is not None}
    out.pop("_metrics", None)
    return out


def metrics_of(wire: dict[str, Any]) -> dict[str, int]:
    return dict(wire.get("_metrics", {}))


# --------------------------------------------------------------------------- #
# 参考分页
# --------------------------------------------------------------------------- #

@dataclass(slots=True)
class ReferencePage:
    position: int                       # 从 0 开始的页序号
    request: dict[str, Any]             # 规范化公开输入（不含具体游标串）
    row_ids: tuple[str, ...]
    total_count: int
    has_cursor: bool
    error: str | None
    reference_cursor: str               # 检查器自签的语义令牌

    def expectation(self) -> dict[str, Any]:
        return {
            "position": self.position,
            "row_ids": list(self.row_ids),
            "total_count": self.total_count,
            "has_cursor": self.has_cursor,
            "error": self.error,
        }


@dataclass(slots=True)
class ReferencePagination:
    reader_id: str
    page_size: int
    sort_key: str
    filters: tuple[tuple[str, str], ...]
    pages: list[ReferencePage] = field(default_factory=list)

    def expected_row_ids(self) -> list[str]:
        ids: list[str] = []
        for page in self.pages:
            ids.extend(page.row_ids)
        return ids


def _reference_token(reader_id: str, page_size: int, sort_key: str,
                     filters: tuple[tuple[str, str], ...], position: int,
                     last_id: str | None, view_version: int) -> str:
    """检查器的参考游标：纯语义、确定性、无密钥。"""
    payload = {
        "ref": True,
        "reader_id": reader_id,
        "page_size": page_size,
        "sort_key": sort_key,
        "filters": [list(pair) for pair in filters],
        "position": position,
        "last_id": last_id,
        "view_version": view_version,
    }
    return "ref." + canonical_json(payload)


class ReferencePaginator:
    """从可见结果采集参考分页；同时记录每一步的服务器游标用于重放。"""

    def __init__(self) -> None:
        self._server_cursors: dict[str, list[str | None]] = {}

    def collect(
        self,
        label: str,
        server: Any,
        reader_id: str,
        page_size: int,
        sort_key: str = "member_id",
        filters: tuple[tuple[str, str], ...] = (),
        max_pages: int = 100,
    ) -> ReferencePagination:
        pagination = ReferencePagination(
            reader_id, page_size, sort_key, tuple(filters)
        )
        server_cursors: list[str | None] = []
        cursor: str | None = None
        for position in range(max_pages):
            query = PageQuery.create(
                reader_id, page_size, sort_key,
                dict(filters) if filters else None, cursor=cursor,
            )
            wire = BarrierTransport().query(server, query)
            ref_cursor = _reference_token(
                reader_id, page_size, sort_key, tuple(filters), position,
                wire["rows"][-1]["member_id"] if wire["rows"] else None,
                wire["view_version"],
            )
            page = ReferencePage(
                position=position,
                request={
                    "reader_id": reader_id,
                    "page_size": page_size,
                    "sort_key": sort_key,
                    "filters": [list(p) for p in filters],
                    "reference_cursor": ref_cursor,
                },
                row_ids=tuple(row["member_id"] for row in wire["rows"]),
                total_count=wire["total_count"],
                has_cursor=wire["next_cursor"] is not None,
                error=wire["error"],
                reference_cursor=ref_cursor,
            )
            pagination.pages.append(page)
            server_cursors.append(cursor)
            cursor = wire["next_cursor"]
            if cursor is None:
                break
        self._server_cursors[label] = server_cursors
        return pagination

    def server_cursor_at(self, label: str, position: int) -> str | None:
        return self._server_cursors[label][position]


# --------------------------------------------------------------------------- #
# 查询计划
# --------------------------------------------------------------------------- #

@dataclass(frozen=True, slots=True)
class PlannedQuery:
    name: str
    reader_id: str
    page_size: int
    sort_key: str
    filters: tuple[tuple[str, str], ...]
    use_cursor_from: str | None       # 复用指定计划名上一步的游标
    cursor_position: int              # 复用第几个页位置（0=首页之后）


def default_query_plan(reader_id: str,
                       filters_options: tuple[dict[str, str] | None, ...],
                       page_sizes: tuple[int, ...] = (1, 2, 3, 5, 7, 13)) -> list[PlannedQuery]:
    """覆盖：边界页长、全部排序键（含并列键）、过滤（含越过撤回边界）。"""
    plan: list[PlannedQuery] = []
    for sort_key in ("member_id", "name", "department", "tag"):
        for page_size in page_sizes:
            for filters in filters_options:
                normalized = tuple(sorted(filters.items())) if filters else ()
                plan.append(PlannedQuery(
                    name=f"{sort_key}|ps{page_size}|{dict(normalized) or 'none'}",
                    reader_id=reader_id,
                    page_size=page_size,
                    sort_key=sort_key,
                    filters=normalized,
                    use_cursor_from=None,
                    cursor_position=0,
                ))
    # 显式的翻页续查链：step0 是无游标首查，之后逐节链接上一节的游标，
    # 不依赖主网格里是否存在某个特定页长。
    for sort_key in ("member_id", "name", "department", "tag"):
        for step in range(6):
            plan.append(PlannedQuery(
                name=f"walk|{sort_key}|step{step}",
                reader_id=reader_id,
                page_size=3,
                sort_key=sort_key,
                filters=(),
                use_cursor_from=(
                    f"walk|{sort_key}|step{step - 1}" if step > 0 else None
                ),
                cursor_position=0,
            ))
    return plan


# --------------------------------------------------------------------------- #
# 配对比对
# --------------------------------------------------------------------------- #

@dataclass(slots=True)
class Difference:
    seq: int
    plan_name: str
    field: str
    request: dict[str, Any]
    reference: dict[str, Any]
    server_a: dict[str, Any]
    server_b: dict[str, Any]
    metrics_a: dict[str, int]
    metrics_b: dict[str, int]
    transcript_a: list[dict[str, Any]]
    transcript_b: list[dict[str, Any]]

    def as_evidence(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "plan_name": self.plan_name,
            "field": self.field,
            "request": self.request,
            "reference_expectation": self.reference,
            "server_a": self.server_a,
            "server_b": self.server_b,
            "metrics_a": self.metrics_a,
            "metrics_b": self.metrics_b,
            "transcript_a": self.transcript_a,
            "transcript_b": self.transcript_b,
        }


@dataclass(slots=True)
class ComparisonReport:
    server_a_label: str
    server_b_label: str
    compared: int
    first_difference: Difference | None
    all_differences: list[Difference] = field(default_factory=list)
    metric_totals_a: dict[str, int] = field(default_factory=dict)
    metric_totals_b: dict[str, int] = field(default_factory=dict)

    @property
    def equivalent(self) -> bool:
        return self.first_difference is None


def _empty_metric_totals() -> dict[str, int]:
    return {"rows_read": 0, "index_probes": 0,
            "bytes_returned": 0, "storage_bytes_scanned": 0}


def run_query_plan(
    plan: list[PlannedQuery],
    server_a: Any,
    server_b: Any,
    *,
    compare_metrics: bool = True,
    stop_at_first: bool = True,
) -> ComparisonReport:
    """在两台服务器上重放同一计划。续查游标各自向本服务器换取。"""
    transport_a = BarrierTransport()
    transport_b = BarrierTransport()
    # plan_name -> 各页位置返回的游标（两台服务器分别维护）
    cursors_a: dict[str, list[str | None]] = {}
    cursors_b: dict[str, list[str | None]] = {}
    totals_a = _empty_metric_totals()
    totals_b = _empty_metric_totals()
    differences: list[Difference] = []
    first: Difference | None = None
    compared = 0

    for seq, item in enumerate(plan, start=1):
        compared = seq
        cursor_a = cursor_b = None
        if item.use_cursor_from is not None:
            cursor_a = cursors_a[item.use_cursor_from][-1]
            cursor_b = cursors_b[item.use_cursor_from][-1]

        query_a = PageQuery.create(
            item.reader_id, item.page_size, item.sort_key,
            dict(item.filters) if item.filters else None, cursor=cursor_a,
        )
        query_b = PageQuery.create(
            item.reader_id, item.page_size, item.sort_key,
            dict(item.filters) if item.filters else None, cursor=cursor_b,
        )
        wire_a = transport_a.query(server_a, query_a)
        wire_b = transport_b.query(server_b, query_b)
        cursors_a.setdefault(item.name, []).append(wire_a["next_cursor"])
        cursors_b.setdefault(item.name, []).append(wire_b["next_cursor"])

        for key, value in metrics_of(wire_a).items():
            totals_a[key] = totals_a.get(key, 0) + value
        for key, value in metrics_of(wire_b).items():
            totals_b[key] = totals_b.get(key, 0) + value

        norm_a = normalize_wire(wire_a)
        norm_b = normalize_wire(wire_b)
        request_dump = {
            "reader_id": item.reader_id,
            "page_size": item.page_size,
            "sort_key": item.sort_key,
            "filters": [list(p) for p in item.filters],
            "cursor_used": cursor_a is not None or cursor_b is not None,
        }

        diff_field: str | None = None
        if norm_a != norm_b:
            for key in sorted(set(norm_a) | set(norm_b)):
                if norm_a.get(key) != norm_b.get(key):
                    diff_field = key
                    break
            diff_field = diff_field or "response"
        elif compare_metrics and metrics_of(wire_a) != metrics_of(wire_b):
            ma, mb = metrics_of(wire_a), metrics_of(wire_b)
            diff_field = next(
                k for k in sorted(set(ma) | set(mb)) if ma.get(k) != mb.get(k)
            )

        if diff_field is not None:
            difference = Difference(
                seq=seq,
                plan_name=item.name,
                field=diff_field,
                request=request_dump,
                reference=normalize_wire(wire_a),  # A 同时充当参考期望
                server_a=norm_a,
                server_b=norm_b,
                metrics_a=metrics_of(wire_a),
                metrics_b=metrics_of(wire_b),
                transcript_a=transport_a.transcript(),
                transcript_b=transport_b.transcript(),
            )
            differences.append(difference)
            if first is None:
                first = difference
            if stop_at_first:
                break

    return ComparisonReport(
        server_a_label=server_a.label,
        server_b_label=server_b.label,
        compared=compared,
        first_difference=first,
        all_differences=differences,
        metric_totals_a=totals_a,
        metric_totals_b=totals_b,
    )


def write_evidence(report: ComparisonReport, path: str | Path) -> Path:
    """把最早差异（或等价结论）落为确定性 JSON 证据。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "equivalent": report.equivalent,
        "server_a": report.server_a_label,
        "server_b": report.server_b_label,
        "compared_calls": report.compared,
        "metric_totals_a": report.metric_totals_a,
        "metric_totals_b": report.metric_totals_b,
        "difference_count": len(report.all_differences),
        "first_difference": (
            report.first_difference.as_evidence()
            if report.first_difference is not None else None
        ),
    }
    path.write_text(canonical_json(payload), encoding="utf-8")
    return path


def compare_scenario_results(result_a: dict[str, Any],
                             result_b: dict[str, Any]) -> dict[str, Any]:
    """比较两个场景重放结果（S1/S2/S3），逐步骤规范化响应。"""
    steps_a = result_a["steps"]
    steps_b = result_b["steps"]
    mismatches: list[dict[str, Any]] = []
    for index, (step_a, step_b) in enumerate(zip(steps_a, steps_b)):
        wire_a = step_a["response"]
        wire_b = step_b["response"]
        # 传输屏障事件两侧应完全相同；屏障后的应用层响应单独规范化。
        na = _normalize_step(wire_a)
        nb = _normalize_step(wire_b)
        if na != nb:
            mismatches.append({
                "step_index": index,
                "step": step_a["step"],
                "server_a": na,
                "server_b": nb,
            })
    return {
        "scenario": result_a["scenario"],
        "equivalent": not mismatches,
        "mismatch_count": len(mismatches),
        "first_mismatch": mismatches[0] if mismatches else None,
    }


def _normalize_step(wire: dict[str, Any]) -> dict[str, Any]:
    if "transport" in wire:
        return dict(wire)
    return normalize_wire(wire)


# --------------------------------------------------------------------------- #
# refresh / 角色撤回矩阵：F6（错误分类）与 F7（回执旋转）只能在这条路径暴露
# --------------------------------------------------------------------------- #

@dataclass(slots=True)
class RefreshDifference:
    seq: int
    case: str
    field: str
    request: dict[str, Any]
    server_a: dict[str, Any]
    server_b: dict[str, Any]

    def as_evidence(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "case": self.case,
            "field": self.field,
            "request": self.request,
            "server_a": self.server_a,
            "server_b": self.server_b,
        }


def compare_refresh_matrix(server_a: Any, server_b: Any,
                           reader_id: str,
                           grant_role: str = "role_hr") -> RefreshDifference | None:
    """对两台服务器执行完全相同的 refresh 序列，返回最早差异。

    序列覆盖：普通刷新、同 nonce 重试（幂等）、签出后撤回再刷新（F6）、
    屏障丢回执后的重试（F7）。所有管理动作（签出/撤回/视图发布）在两侧
    成对执行，保证公开输入一致。
    """
    transport_a = BarrierTransport()
    transport_b = BarrierTransport()
    seq = 0

    def call(case: str, nonce: str, grant_id: str | None,
             rule_a: BarrierRule | None = None,
             rule_b: BarrierRule | None = None) -> RefreshDifference | None:
        nonlocal seq
        if rule_a is not None:
            transport_a.add_rule(rule_a)
        if rule_b is not None:
            transport_b.add_rule(rule_b)
        seq += 1
        wire_a = transport_a.refresh(server_a, reader_id, nonce, grant_id)
        wire_b = transport_b.refresh(server_b, reader_id, nonce, grant_id)
        na, nb = normalize_wire(wire_a), normalize_wire(wire_b)
        if na != nb:
            field = next(
                key for key in sorted(set(na) | set(nb))
                if na.get(key) != nb.get(key)
            )
            return RefreshDifference(
                seq=seq, case=case, field=field,
                request={"reader_id": reader_id, "nonce": nonce,
                         "grant_id": grant_id},
                server_a=na, server_b=nb,
            )
        return None

    # 1) 普通刷新 + 同 nonce 重试（幂等回执）。
    for case, nonce in (("first", "matrix-n-1"), ("retry", "matrix-n-1"),
                        ("retry_again", "matrix-n-1")):
        diff = call(case, nonce, None)
        if diff:
            return diff

    # 2) 签出新角色、立刻撤回，再带 grant 刷新 —— F6 的错误分类对照。
    grant_a = server_a.checkout_role(reader_id, grant_role)
    grant_b = server_b.checkout_role(reader_id, grant_role)
    server_a.revoke_role(grant_a)
    server_b.revoke_role(grant_b)
    diff = call("revoked_grant", "matrix-n-2", grant_a)
    if diff:
        return diff
    diff = call("revoked_grant_retry", "matrix-n-2", grant_a)
    if diff:
        return diff

    # 3) 后置屏障丢回执 + 同 nonce 重试 —— F7 的旋转对照。
    diff = call(
        "post_barrier", "matrix-n-3", None,
        rule_a=BarrierRule(seq + 1, "post", "refresh"),
        rule_b=BarrierRule(seq + 1, "post", "refresh"),
    )
    if diff:
        return diff
    diff = call("post_barrier_retry", "matrix-n-3", None)
    if diff:
        return diff
    return None


def compare_stale_cursor_handling(server_a: Any, server_b: Any,
                                  reader_id: str) -> RefreshDifference | None:
    """视图发布后复用旧游标：硬化实现报 VIEW_STALE，F4 继续服务旧视图。

    两台服务器成对执行完全相同的发布动作，保证公开输入一致。
    """
    transport_a = BarrierTransport()
    transport_b = BarrierTransport()
    query_factory = lambda cursor: PageQuery.create(
        reader_id, 3, sort_key="name",
        filters={"department": "dept_platform"}, cursor=cursor,
    )

    first_a = transport_a.query(server_a, query_factory(None))
    first_b = transport_b.query(server_b, query_factory(None))
    cursor_a = first_a["next_cursor"]
    cursor_b = first_b["next_cursor"]
    if cursor_a is None or cursor_b is None:
        return None

    # 两侧各发布一次视图，然后都复用发布前的旧游标。
    server_a.advance_view(reader_id)
    server_b.advance_view(reader_id)
    stale_a = transport_a.query(server_a, query_factory(cursor_a))
    stale_b = transport_b.query(server_b, query_factory(cursor_b))
    na, nb = normalize_wire(stale_a), normalize_wire(stale_b)
    if na != nb:
        field = next(
            key for key in sorted(set(na) | set(nb)) if na.get(key) != nb.get(key)
        )
        return RefreshDifference(
            seq=2,
            case="reuse_cursor_after_view_advance",
            field=field,
            request={"reader_id": reader_id, "page_size": 3,
                     "sort_key": "name",
                     "filters": [["department", "dept_platform"]],
                     "cursor_used": "pre-advance"},
            server_a=na,
            server_b=nb,
        )
    return None

"""三个可重放场景脚本。

每个场景只通过 :class:`BarrierTransport` 访问服务器，全部输入与屏障规则都
是声明式的：同一场景可以原样重放到任意服务器（硬化 A/B、泄漏变体）上，
检查器据此逐调用比对。

场景
====
S1 pinned_prev_page      读者长期固定上一页：视图多次刷新后仍用旧游标
S2 revoked_grant         新角色预先签出，但在使用前被撤回
S3 receipt_lost_refresh  刷新在服务器侧成功，回执穿越后置屏障丢失后重试
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .model import PageQuery
from .transport import BarrierRule, BarrierTransport


@dataclass(frozen=True, slots=True)
class Scenario:
    name: str
    title: str
    reader_id: str
    barrier_rules: tuple[BarrierRule, ...]
    run_fn_name: str

    def build_transport(self) -> BarrierTransport:
        return BarrierTransport(list(self.barrier_rules))


# --------------------------------------------------------------------------- #
# 场景 S1：长期固定上一页
# --------------------------------------------------------------------------- #

def run_pinned_prev_page(transport: BarrierTransport, server: Any,
                         reader_id: str = "ada") -> dict[str, Any]:
    """读者把第一页游标长期保存；期间目录两次发布，旧游标必须稳定报错。"""
    steps: list[dict[str, Any]] = []

    first = transport.query(
        server, PageQuery.create(reader_id, 5, sort_key="name",
                                 filters={"department": "dept_platform"})
    )
    steps.append({"step": "open_first_page", "response": first})
    pinned_cursor = first["next_cursor"]

    for round_index in (1, 2):
        advanced = transport.advance_view(server, reader_id)
        steps.append({"step": f"directory_republish_{round_index}",
                      "response": advanced})
        stale = transport.query(
            server,
            PageQuery.create(reader_id, 5, sort_key="name",
                             filters={"department": "dept_platform"},
                             cursor=pinned_cursor),
        )
        steps.append({"step": f"reuse_pinned_cursor_{round_index}",
                      "response": stale})

    # 新鲜游标应当能在最新视图上正常翻页（对照组）。
    fresh = transport.query(
        server, PageQuery.create(reader_id, 5, sort_key="name",
                                 filters={"department": "dept_platform"})
    )
    steps.append({"step": "fresh_cursor_control", "response": fresh})
    return {"scenario": "pinned_prev_page", "steps": steps,
            "transcript": transport.transcript()}


# --------------------------------------------------------------------------- #
# 场景 S2：预先签出的角色被撤回
# --------------------------------------------------------------------------- #

def run_revoked_grant(transport: BarrierTransport, server: Any,
                      reader_id: str = "ada") -> dict[str, Any]:
    steps: list[dict[str, Any]] = []

    # 基线：一次正常刷新成功（调用序号 1，无屏障），固定后续屏障的序号。
    baseline = transport.refresh(server, reader_id, "nonce-revoked-0")
    steps.append({"step": "baseline_refresh", "response": baseline})

    # 新角色预先签出，随后在读者使用之前被撤回（服务器侧管理动作）。
    grant_id = server.checkout_role(reader_id, "role_hr")
    server.revoke_role(grant_id)
    steps.append({"step": "checkout_then_revoke",
                  "response": {"grant_id": grant_id, "revoked": True}})

    # 调用序号 2：前置屏障 —— 请求未到达服务器，客户端只看到不可达。
    blocked = transport.refresh(
        server, reader_id, "nonce-revoked-1", grant_id
    )
    steps.append({"step": "revoked_refresh_pre_barrier", "response": blocked})

    # 调用序号 3：同 nonce 重试真正送达，必须报 ROLE_REVOKED。
    retry = transport.refresh(server, reader_id, "nonce-revoked-1", grant_id)
    steps.append({"step": "retry_hits_revocation", "response": retry})
    return {"scenario": "revoked_grant", "steps": steps,
            "transcript": transport.transcript()}


# --------------------------------------------------------------------------- #
# 场景 S3：刷新成功但回执丢失
# --------------------------------------------------------------------------- #

def run_receipt_lost_refresh(transport: BarrierTransport, server: Any,
                             reader_id: str = "ada") -> dict[str, Any]:
    steps: list[dict[str, Any]] = []

    # 第 1 次调用：后置屏障 —— 服务器刷新成功，回执在回程丢失。
    lost = transport.refresh(server, reader_id, "nonce-receipt-7")
    steps.append({"step": "first_refresh_post_barrier", "response": lost})

    # 第 2 次：同 nonce 重试，硬化实现必须原样返回同一回执。
    retry_one = transport.refresh(server, reader_id, "nonce-receipt-7")
    steps.append({"step": "retry_after_timeout", "response": retry_one})

    # 第 3 次：再次重试，结果仍须逐字段相同。
    retry_two = transport.refresh(server, reader_id, "nonce-receipt-7")
    steps.append({"step": "second_retry", "response": retry_two})

    # 新 nonce 才应产生新版本号。
    newer = transport.refresh(server, reader_id, "nonce-receipt-8")
    steps.append({"step": "new_nonce_advances_view", "response": newer})
    return {"scenario": "receipt_lost_refresh", "steps": steps,
            "transcript": transport.transcript()}


# --------------------------------------------------------------------------- #
# 场景登记表
# --------------------------------------------------------------------------- #

_RUNNERS: dict[str, Callable[..., dict[str, Any]]] = {
    "pinned_prev_page": run_pinned_prev_page,
    "revoked_grant": run_revoked_grant,
    "receipt_lost_refresh": run_receipt_lost_refresh,
}


def build_scenarios() -> list[Scenario]:
    return [
        Scenario(
            name="S1",
            title="读者长期固定上一页",
            reader_id="ada",
            barrier_rules=(),
            run_fn_name="pinned_prev_page",
        ),
        Scenario(
            name="S2",
            title="新角色预先签出但已被撤销",
            reader_id="ada",
            # 调用 1 是基线刷新；撤回后的首次请求（调用 2）被前置屏障拦掉。
            barrier_rules=(BarrierRule(at_call=2, side="pre", op="refresh"),),
            run_fn_name="revoked_grant",
        ),
        Scenario(
            name="S3",
            title="游标刷新成功却丢回执",
            reader_id="ada",
            # 第一次 refresh 后置丢失：服务器已生效，重试走幂等路径。
            barrier_rules=(BarrierRule(at_call=1, side="post", op="refresh"),),
            run_fn_name="receipt_lost_refresh",
        ),
    ]


def run_scenario(scenario: Scenario, server: Any) -> dict[str, Any]:
    """在指定服务器上重放场景，返回结构化结果（含完整传输日志）。"""
    transport = scenario.build_transport()
    result = _RUNNERS[scenario.run_fn_name](
        transport, server, scenario.reader_id
    )
    result["scenario_name"] = scenario.name
    result["scenario_title"] = scenario.title
    result["server_label"] = server.label
    result["barrier_rules"] = [
        {"at_call": rule.at_call, "side": rule.side, "op": rule.op}
        for rule in scenario.barrier_rules
    ]
    return result

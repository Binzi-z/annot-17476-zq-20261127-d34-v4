"""可控读取屏障（离线网络模拟）。

屏障是放在客户端与服务器之间的一层确定性传输，支持：

* 前置屏障 pre —— 请求送达服务器之前丢失（服务器从未收到，无副作用）；
* 后置屏障 post —— 服务器处理成功、回执在返回路上丢失（服务器有副作用，
  客户端没看到响应，重试触发幂等路径）；
* 按“全局调用序号”精确触发，每个屏障事件都是一条可重放证据。

传输把每次调用都记录成 :class:`TransportEvent`，检查器与回放器共用这份
日志，保证“当时发生了什么”可以逐字节复现。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .model import canonical_json


@dataclass(frozen=True, slots=True)
class BarrierRule:
    """在第 at_call 次调用（从 1 起）对指定操作施加屏障。"""

    at_call: int
    side: str          # "pre" 或 "post"
    op: str            # "query" / "refresh" / "advance_view" / "any"

    def matches(self, call_index: int, op: str) -> bool:
        return self.at_call == call_index and (
            self.op == "any" or self.op == op
        )


@dataclass(frozen=True, slots=True)
class TransportEvent:
    call_index: int
    op: str
    side: str                       # "delivered" / "pre_blocked" / "post_blocked"
    request: dict[str, Any]
    response: dict[str, Any] | None
    barrier: dict[str, Any] | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "call_index": self.call_index,
            "op": self.op,
            "side": self.side,
            "request": self.request,
            "response": self.response,
            "barrier": self.barrier,
        }


class BarrierTransport:
    """服务器前面的可控屏障；调用语义与 RPC 完全一致，只多了丢包控制。"""

    def __init__(self, rules: list[BarrierRule] | None = None) -> None:
        self._rules = list(rules or [])
        self._call_index = 0
        self.events: list[TransportEvent] = []

    # ------------------------------------------------------------------ #

    def add_rule(self, rule: BarrierRule) -> None:
        self._rules.append(rule)

    def reset(self) -> None:
        self._call_index = 0
        self.events.clear()

    def _matching_rule(self, op: str) -> BarrierRule | None:
        for rule in self._rules:
            if rule.matches(self._call_index, op):
                return rule
        return None

    def _invoke(
        self,
        op: str,
        request: dict[str, Any],
        handler: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        self._call_index += 1
        index = self._call_index
        rule = self._matching_rule(op)

        if rule is not None and rule.side == "pre":
            event = TransportEvent(
                index, op, "pre_blocked", request, None,
                {"at_call": rule.at_call, "side": "pre"},
            )
            self.events.append(event)
            # 前置屏障：请求从未到达，返回传输层“不可用”占位，不触达服务器。
            return {"transport": "unreachable", "call_index": index}

        response = handler()

        if rule is not None and rule.side == "post":
            event = TransportEvent(
                index, op, "post_blocked", request, None,
                {"at_call": rule.at_call, "side": "post"},
            )
            self.events.append(event)
            # 后置屏障：服务器已执行且有副作用，客户端只收到传输层超时。
            return {"transport": "timeout", "call_index": index}

        self.events.append(
            TransportEvent(index, op, "delivered", request, response, None)
        )
        return response

    # ------------------------------------------------------------------ #
    # 三个 RPC 入口
    # ------------------------------------------------------------------ #

    def query(self, server, query) -> dict[str, Any]:  # noqa: ANN001
        request = {
            "reader_id": query.reader_id,
            "page_size": query.page_size,
            "sort_key": query.sort_key,
            "filters": [list(p) for p in query.filters],
            "cursor": query.cursor,
        }

        def handler() -> dict[str, Any]:
            response, metrics = server.query(query)
            wire = response.as_wire()
            wire["_metrics"] = {
                "rows_read": metrics.rows_read,
                "index_probes": metrics.index_probes,
                "bytes_returned": metrics.bytes_returned,
                "storage_bytes_scanned": metrics.storage_bytes_scanned,
            }
            return wire

        return self._invoke("query", request, handler)

    def refresh(self, server, reader_id: str, nonce: str,
                grant_id: str | None = None) -> dict[str, Any]:  # noqa: ANN001
        request = {
            "reader_id": reader_id, "nonce": nonce, "grant_id": grant_id,
        }

        def handler() -> dict[str, Any]:
            public, metrics = server.refresh(reader_id, nonce, grant_id)
            public = dict(public)
            public["_metrics"] = {
                "rows_read": metrics.rows_read,
                "index_probes": metrics.index_probes,
                "bytes_returned": metrics.bytes_returned,
                "storage_bytes_scanned": metrics.storage_bytes_scanned,
            }
            return public

        return self._invoke("refresh", request, handler)

    def advance_view(self, server, reader_id: str) -> dict[str, Any]:  # noqa: ANN001
        request = {"reader_id": reader_id}

        def handler() -> dict[str, Any]:
            version = server.advance_view(reader_id)
            return {"view_version": version}

        return self._invoke("advance_view", request, handler)

    # ------------------------------------------------------------------ #

    def transcript(self) -> list[dict[str, Any]]:
        """确定性传输日志（证据文件直接落盘这份结构）。"""
        return [event.as_dict() for event in self.events]

    def transcript_bytes(self) -> int:
        return len(canonical_json(self.transcript()).encode("utf-8"))

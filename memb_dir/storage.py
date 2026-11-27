"""带计量的角色索引存储。

两台服务器共享同一存储布局，这是“实际访问量可比”的前提：

* members_by_id       —— 主键区，每条记录的读取都计入 rows_read；
* role_index          —— 角色 -> 成员 id 列表（按 member_id 排序），
                          索引命中计入 index_probes；
* 每条记录按 :meth:`Member.to_storage_bytes` 的字节数计入
  storage_bytes_scanned，用来量化“只变一名隐藏人”的真实存储差异。

计量计数器在每次公开操作开始时快照、结束时结算（见 Metrics），因此一次
查询读到多少行、扫了多少字节都是实测值而非估算。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .model import Member, Metrics


@dataclass(slots=True)
class StorageCounters:
    rows_read: int = 0
    index_probes: int = 0
    bytes_scanned: int = 0


class MemberStore:
    def __init__(self, members: Iterable[Member]) -> None:
        self._members: dict[str, Member] = {}
        self._bytes: dict[str, int] = {}
        role_index: dict[str, list[str]] = {}
        for member in members:
            if member.member_id in self._members:
                raise ValueError(f"duplicate member_id {member.member_id}")
            self._members[member.member_id] = member
            self._bytes[member.member_id] = len(member.to_storage_bytes())
            for role in member.allowed_roles:
                role_index.setdefault(role, []).append(member.member_id)
        for ids in role_index.values():
            ids.sort()
        self._role_index: dict[str, tuple[str, ...]] = {
            role: tuple(ids) for role, ids in role_index.items()
        }
        self._total_storage_bytes = sum(self._bytes.values())
        self.counters = StorageCounters()

    # ------------------------------------------------------------------ #
    # 基础属性
    # ------------------------------------------------------------------ #

    def __len__(self) -> int:
        return len(self._members)

    @property
    def total_storage_bytes(self) -> int:
        return self._total_storage_bytes

    def storage_bytes_of(self, member_id: str) -> int:
        return self._bytes[member_id]

    def get(self, member_id: str) -> Member:
        """主键读取 —— 计入一次 rows_read。"""
        member = self._members[member_id]
        self.counters.rows_read += 1
        self.counters.bytes_scanned += self._bytes[member_id]
        return member

    def get_quietly(self, member_id: str) -> Member:
        """不计数的读取（仅供检查器/视图内部使用，服务器热路径禁止调用）。"""
        return self._members[member_id]

    # ------------------------------------------------------------------ #
    # 角色索引热路径
    # ------------------------------------------------------------------ #

    def candidate_ids_for_roles(self, roles: frozenset[str]) -> tuple[str, ...]:
        """合并多个角色的索引列表并去重，整体计一次索引探测。

        两个目录只要角色 -> id 集合相同，探测结果就相同；隐藏人若只挂在
        目标读者没有的角色上，根本不会出现在候选列表里。
        """
        self.counters.index_probes += 1
        merged: set[str] = set()
        for role in roles:
            merged.update(self._role_index.get(role, ()))
        return tuple(sorted(merged))

    def read_candidates(self, member_ids: Iterable[str]) -> list[Member]:
        """按候选 id 批量实读 —— 隐藏人不在候选列表中时不会被触碰。"""
        out: list[Member] = []
        for member_id in member_ids:
            out.append(self.get(member_id))
        return out

    # ------------------------------------------------------------------ #
    # 计量快照
    # ------------------------------------------------------------------ #

    def snapshot(self) -> StorageCounters:
        return StorageCounters(
            rows_read=self.counters.rows_read,
            index_probes=self.counters.index_probes,
            bytes_scanned=self.counters.bytes_scanned,
        )

    def settle(self, before: StorageCounters, wire_bytes: int) -> Metrics:
        return Metrics(
            rows_read=self.counters.rows_read - before.rows_read,
            index_probes=self.counters.index_probes - before.index_probes,
            bytes_returned=wire_bytes,
            storage_bytes_scanned=self.counters.bytes_scanned - before.bytes_scanned,
        )

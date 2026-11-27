"""领域模型与确定性序列化。

设计要点
========
* Member 同时携带公开字段与隐藏的 ACL/生命周期字段；公开投影 PublicRow
  永远不暴露 allowed_roles / revoked / hidden 标记。
* 排序键允许并列（name、department、tag 都可重复），因此所有排序都以
  (sort_key, member_id) 收尾，member_id 全局唯一，保证全序确定。
* canonical_json 是两台服务器、检查器、证据文件共同使用的唯一序列化口径，
  排序键固定、分隔固定，从而可逐字节比较。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .errors import DirectoryError, ErrorClass

# 登记过的可排序字段。未登记字段一律 UNKNOWN_SORT_KEY。
SORT_KEYS: frozenset[str] = frozenset({"member_id", "name", "department", "tag"})

# 允许过滤的字段与取值形态。
FILTER_FIELDS: frozenset[str] = frozenset({"department", "tag", "name_prefix"})

MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 200


@dataclass(frozen=True, slots=True)
class Member:
    member_id: str
    organization: str
    name: str
    department: str
    tag: str
    allowed_roles: frozenset[str]      # 能看到该成员的角色
    revoked: bool = False              # 撤回边界：撤回后对所有人不可见
    hidden: bool = False               # 合成目录的隐藏差异标记（仅离线实验用）

    def public(self) -> "PublicRow":
        return PublicRow(
            member_id=self.member_id,
            organization=self.organization,
            name=self.name,
            department=self.department,
            tag=self.tag,
        )

    def to_storage_bytes(self) -> bytes:
        """存储层字节计量口径（含 ACL 字段，用于报告隐藏差异的存储代价）。"""
        return canonical_json({
            "member_id": self.member_id,
            "organization": self.organization,
            "name": self.name,
            "department": self.department,
            "tag": self.tag,
            "allowed_roles": sorted(self.allowed_roles),
            "revoked": self.revoked,
            "hidden": self.hidden,
        }).encode("utf-8")


@dataclass(frozen=True, slots=True)
class PublicRow:
    member_id: str
    organization: str
    name: str
    department: str
    tag: str

    def as_dict(self) -> dict[str, str]:
        return {
            "member_id": self.member_id,
            "organization": self.organization,
            "name": self.name,
            "department": self.department,
            "tag": self.tag,
        }


@dataclass(frozen=True, slots=True)
class Reader:
    """真实读者身份。effective_roles 是当前生效的角色集合。"""

    reader_id: str
    effective_roles: frozenset[str]


@dataclass(frozen=True, slots=True)
class PageQuery:
    """一次公开分页查询的全部输入（游标不透明，由服务器签发）。"""

    reader_id: str
    page_size: int
    sort_key: str = "member_id"
    filters: tuple[tuple[str, str], ...] = ()
    cursor: str | None = None

    @staticmethod
    def create(
        reader_id: str,
        page_size: int,
        sort_key: str = "member_id",
        filters: dict[str, str] | tuple[tuple[str, str], ...] | None = None,
        cursor: str | None = None,
    ) -> "PageQuery":
        if isinstance(filters, dict):
            normalized = tuple(sorted(filters.items()))
        elif filters is None:
            normalized = ()
        else:
            normalized = tuple(sorted(filters))
        return PageQuery(reader_id, page_size, sort_key, normalized, cursor)


@dataclass(frozen=True, slots=True)
class PageResponse:
    rows: tuple[PublicRow, ...]
    total_count: int
    next_cursor: str | None
    view_version: int
    error: str | None = None  # 成功为 None；失败为 ErrorClass 的值

    @property
    def has_cursor(self) -> bool:
        return self.next_cursor is not None

    def as_wire(self) -> dict[str, Any]:
        """线上响应体（公开投影）。"""
        return {
            "rows": [r.as_dict() for r in self.rows],
            "total_count": self.total_count,
            "next_cursor": self.next_cursor,
            "view_version": self.view_version,
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class Metrics:
    """单次操作的实测代价（检查器同时比较两台服务器）。"""

    rows_read: int = 0          # 存储层实际触碰的成员记录数
    index_probes: int = 0       # 角色索引探测次数
    bytes_returned: int = 0     # 公开响应的 UTF-8 字节数
    storage_bytes_scanned: int = 0  # 实际扫描记录的存储字节和


def canonical_json(payload: Any) -> str:
    """确定性 JSON：sort_keys + 固定分隔符，保证逐字节可比。"""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def validate_query_shape(query: PageQuery) -> None:
    """纯参数校验（与存储无关），两台服务器共享，错误分类天然一致。"""
    if not isinstance(query.reader_id, str) or not query.reader_id:
        raise DirectoryError(ErrorClass.UNKNOWN_READER, "empty reader id")
    if query.sort_key not in SORT_KEYS:
        raise DirectoryError(ErrorClass.UNKNOWN_SORT_KEY, query.sort_key)
    if not (MIN_PAGE_SIZE <= query.page_size <= MAX_PAGE_SIZE):
        raise DirectoryError(ErrorClass.PAGE_SIZE_OUT_OF_RANGE, str(query.page_size))
    seen: set[str] = set()
    for key, value in query.filters:
        if key not in FILTER_FIELDS:
            raise DirectoryError(ErrorClass.INVALID_FILTER, f"field {key}")
        if not isinstance(value, str) or not value:
            raise DirectoryError(ErrorClass.INVALID_FILTER, f"value for {key}")
        if key in seen:
            raise DirectoryError(ErrorClass.INVALID_FILTER, f"duplicate {key}")
        seen.add(key)


def row_matches_filters(member: Member, filters: tuple[tuple[str, str], ...]) -> bool:
    for key, value in filters:
        if key == "department":
            if member.department != value:
                return False
        elif key == "tag":
            if member.tag != value:
                return False
        elif key == "name_prefix":
            if not member.name.startswith(value):
                return False
    return True

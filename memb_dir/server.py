"""目录服务器：硬化实现与可注入缺陷的泄漏变体。

硬化语义（两台服务器都必须遵守的公开契约）
==========================================
1. 分页按*真实身份*与*固定可见视图*绑定：游标载荷里同时绑定 reader_id、
   排序键、过滤条件和 view_version，并以 HMAC-SHA256 签名防篡改；
2. 视图刷新（advance_view）后旧游标一律返回 CURSOR_VIEW_STALE —— 这正是
   “读者长期固定上一页”场景的预期错误；
3. 角色在使用前若已撤回，返回 ROLE_REVOKED —— “预先签出新角色但已被撤销”；
4. refresh 以 nonce 幂等：响应在屏障中丢失后重试，必须原样返回同一回执；
5. 排序键可并列，全序以 (sort_key, member_id) 收尾；过滤在*当前视图*上做，
   撤回行可能夹在过滤命中区间内（越过撤回边界），视图物化时已剔除。

LeakyDirectoryServer 通过开关注入 7 类缺陷，全部应被独立检查器捕获：
F1 total_count 按全量候选计数（隐藏面大小泄露）
F2 改用 offset 分页（隐藏行增减导致后续页错位）
F3 过滤时放回撤回行（撤回边界泄露）
F4 忽略游标 view_version（陈旧视图继续服务）
F5 每次查询全表实读（访问量侧通道）
F6 角色撤回误分类为游标损坏（错误分类不一致）
F7 refresh 重试时旋转游标（回执丢失重试不再幂等）
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from .errors import DirectoryError, ErrorClass
from .model import (
    Metrics,
    Member,
    PageQuery,
    PageResponse,
    PublicRow,
    canonical_json,
    row_matches_filters,
    validate_query_shape,
)
from .storage import MemberStore
from .synthetic import Dataset, Reader, is_visible


# --------------------------------------------------------------------------- #
# 角色签出 / 视图
# --------------------------------------------------------------------------- #

@dataclass(frozen=True, slots=True)
class RoleGrant:
    grant_id: str
    reader_id: str
    role: str
    revoked: bool = False


@dataclass(frozen=True, slots=True)
class ViewSnapshot:
    version: int
    reader_id: str
    rows: tuple[Member, ...]                       # 已按 member_id 全序排列
    by_id: dict[str, Member]
    view_hash: str                                 # 可见内容指纹
    candidate_members: tuple[Member, ...] = ()     # 角色候选（含撤回行），物化时缓存

    def fingerprint(self) -> str:
        return self.view_hash


class DirectoryServer:
    """硬化目录服务器。"""

    label = "hardened"

    def __init__(self, dataset: Dataset, hmac_secret: bytes | None = None) -> None:
        self.dataset_name = dataset.name
        self.readers: dict[str, Reader] = dict(dataset.readers)
        self.store = MemberStore(dataset.members)
        secret = hmac_secret if hmac_secret is not None else (
            b"offline-directory-hmac-key::" + dataset.name.encode("utf-8")
        )
        self._secret = secret
        # reader_id -> 当前视图版本号
        self._view_versions: dict[str, int] = {}
        # reader_id -> version -> ViewSnapshot（保留历史版本以演示 stale 判定）
        self._views: dict[str, dict[int, ViewSnapshot]] = {}
        # grant_id -> RoleGrant
        self._grants: dict[str, RoleGrant] = {}
        # (reader_id, nonce) -> 已签发的 refresh 公开响应（幂等表）
        self._refresh_nonces: dict[tuple[str, str], dict[str, Any]] = {}

    # ------------------------------------------------------------------ #
    # 视图物化
    # ------------------------------------------------------------------ #

    def _build_view(self, reader: Reader, version: int) -> ViewSnapshot:
        candidate_ids = self.store.candidate_ids_for_roles(reader.effective_roles)
        candidates = self.store.read_candidates(candidate_ids)
        rows = [m for m in candidates if is_visible(m, reader)]
        rows.sort(key=lambda m: m.member_id)
        digest = hashlib.sha256(
            canonical_json([m.public().as_dict() for m in rows]).encode("utf-8")
        ).hexdigest()
        return ViewSnapshot(
            version=version,
            reader_id=reader.reader_id,
            rows=tuple(rows),
            by_id={m.member_id: m for m in rows},
            view_hash=digest,
            candidate_members=tuple(candidates),
        )

    def _current_view(self, reader: Reader) -> ViewSnapshot:
        version = self._view_versions.get(reader.reader_id, 0)
        bucket = self._views.setdefault(reader.reader_id, {})
        if version not in bucket:
            bucket[version] = self._build_view(reader, version)
        return bucket[version]

    def advance_view(self, reader_id: str) -> int:
        """模拟目录发布：读者可见视图前进一个版本。A/B 两侧调用序列一致。"""
        if reader_id not in self.readers:
            raise DirectoryError(ErrorClass.UNKNOWN_READER, reader_id)
        new_version = self._view_versions.get(reader_id, 0) + 1
        self._view_versions[reader_id] = new_version
        reader = self.readers[reader_id]
        self._views.setdefault(reader_id, {})[new_version] = self._build_view(
            reader, new_version
        )
        return new_version

    # ------------------------------------------------------------------ #
    # 角色签出 / 撤回
    # ------------------------------------------------------------------ #

    def checkout_role(self, reader_id: str, role: str) -> str:
        """预先签出一个新角色，返回 grant_id；签出时即校验读者存在性。"""
        if reader_id not in self.readers:
            raise DirectoryError(ErrorClass.UNKNOWN_READER, reader_id)
        grant_id = f"grant::{reader_id}::{role}::{len(self._grants)}"
        self._grants[grant_id] = RoleGrant(grant_id, reader_id, role)
        return grant_id

    def revoke_role(self, grant_id: str) -> None:
        grant = self._grants.get(grant_id)
        if grant is None:
            return
        self._grants[grant_id] = RoleGrant(
            grant.grant_id, grant.reader_id, grant.role, revoked=True
        )

    def _require_live_grant(self, grant_id: str) -> RoleGrant:
        grant = self._grants.get(grant_id)
        if grant is None:
            raise DirectoryError(ErrorClass.REPLAY_MALFORMED, grant_id)
        if grant.revoked:
            raise self._role_revoked_error(grant)
        return grant

    def _role_revoked_error(self, grant: RoleGrant) -> DirectoryError:
        return DirectoryError(ErrorClass.ROLE_REVOKED, grant.grant_id)

    # ------------------------------------------------------------------ #
    # 游标：HMAC 绑定身份 + 视图 + 排序 + 过滤
    # ------------------------------------------------------------------ #

    def _sign(self, payload_b64: str) -> str:
        mac = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256)
        return base64.urlsafe_b64encode(mac.digest()).rstrip(b"=").decode("ascii")

    def _encode_cursor(self, payload: dict[str, Any]) -> str:
        body = canonical_json(payload).encode("utf-8")
        payload_b64 = base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")
        return f"v1.{payload_b64}.{self._sign(payload_b64)}"

    def _decode_cursor(self, query: PageQuery) -> dict[str, Any]:
        token = query.cursor
        if not token or token.count(".") != 2 or not token.startswith("v1."):
            raise DirectoryError(ErrorClass.CURSOR_MALFORMED, "shape")
        _, payload_b64, signature = token.split(".")
        expected = self._sign(payload_b64)
        if not hmac.compare_digest(signature, expected):
            raise DirectoryError(ErrorClass.CURSOR_MALFORMED, "signature")
        try:
            padded = payload_b64 + "=" * (-len(payload_b64) % 4)
            payload = json.loads(
                base64.urlsafe_b64decode(padded.encode("ascii"))
            )
        except Exception as exc:  # 解码/JSON 失败统一归类为游标损坏
            raise DirectoryError(ErrorClass.CURSOR_MALFORMED, "decode") from exc
        required = {"reader_id", "view_version", "sort_key", "filters", "last_id"}
        if not required.issubset(payload):
            raise DirectoryError(ErrorClass.CURSOR_MALFORMED, "fields")
        if payload["reader_id"] != query.reader_id:
            raise DirectoryError(
                ErrorClass.CURSOR_IDENTITY_MISMATCH, payload["reader_id"]
            )
        if payload["sort_key"] != query.sort_key:
            raise DirectoryError(ErrorClass.CURSOR_MALFORMED, "sort_key mismatch")
        if tuple(map(tuple, payload["filters"])) != query.filters:
            raise DirectoryError(ErrorClass.CURSOR_MALFORMED, "filters mismatch")
        return payload

    # ------------------------------------------------------------------ #
    # 查询
    # ------------------------------------------------------------------ #

    def query(self, query: PageQuery) -> tuple[PageResponse, Metrics]:
        before = self.store.snapshot()
        try:
            response = self._query_inner(query)
        except DirectoryError as exc:
            wire = canonical_json(exc.to_public()).encode("utf-8")
            return (
                PageResponse((), 0, None,
                             self._view_versions.get(query.reader_id, 0),
                             error=exc.code.value),
                self.store.settle(before, len(wire)),
            )
        wire = canonical_json(response.as_wire()).encode("utf-8")
        return response, self.store.settle(before, len(wire))

    def _query_inner(self, query: PageQuery) -> PageResponse:
        validate_query_shape(query)
        reader = self.readers.get(query.reader_id)
        if reader is None:
            raise DirectoryError(ErrorClass.UNKNOWN_READER, query.reader_id)

        view = self._select_view(reader, query)
        payload = self._validate_cursor_against_view(query, view)

        # F5 缺陷：每次查询全表实读，制造访问量侧通道（硬化路径不执行）。
        self._side_channel_full_scan(reader)

        filtered = self._filter_view(view, query)
        total = self._total_count(filtered, view, query)
        ordered_candidates = self._ordered_candidates(view, query)
        page, next_last_id = self._page_slice(
            filtered, query, payload, ordered_candidates
        )

        next_cursor = None
        if next_last_id is not None and len(page) == query.page_size:
            next_cursor = self._encode_cursor({
                "reader_id": reader.reader_id,
                "view_version": view.version,
                "sort_key": query.sort_key,
                "filters": [list(pair) for pair in query.filters],
                "last_id": next_last_id,
            })
        return PageResponse(
            rows=tuple(m.public() for m in page),
            total_count=total,
            next_cursor=next_cursor,
            view_version=view.version,
        )

    def _select_view(self, reader: Reader, query: PageQuery) -> ViewSnapshot:
        return self._current_view(reader)

    def _validate_cursor_against_view(
        self, query: PageQuery, view: ViewSnapshot
    ) -> dict[str, Any] | None:
        if query.cursor is None:
            return None
        payload = self._decode_cursor(query)
        if payload["view_version"] != view.version:
            raise DirectoryError(
                ErrorClass.CURSOR_VIEW_STALE,
                f"cursor@v{payload['view_version']} view@v{view.version}",
            )
        if payload["last_id"] not in view.by_id:
            raise DirectoryError(ErrorClass.CURSOR_MALFORMED, "last_id not in view")
        return payload

    def _side_channel_full_scan(self, reader: Reader) -> None:
        """硬化实现无侧通道；Leaky 的 F5 覆盖此方法。"""

    def _filter_view(
        self, view: ViewSnapshot, query: PageQuery
    ) -> tuple[Member, ...]:
        return tuple(
            m for m in view.rows if row_matches_filters(m, query.filters)
        )

    def _total_count(
        self, filtered: tuple[Member, ...], view: ViewSnapshot, query: PageQuery
    ) -> int:
        return len(filtered)

    def _sort_key(self, member: Member, sort_key: str) -> Any:
        return getattr(member, sort_key)

    def _ordered_candidates(
        self, view: ViewSnapshot, query: PageQuery
    ) -> tuple[Member, ...]:
        """分页定位的候选域。硬化实现只在可见视图内排序。"""
        return tuple(
            sorted(view.rows, key=lambda m: (
                self._sort_key(m, query.sort_key), m.member_id
            ))
        )

    def _page_slice(
        self,
        filtered: tuple[Member, ...],
        query: PageQuery,
        payload: dict[str, Any] | None,
        ordered_candidates: tuple[Member, ...],
    ) -> tuple[list[Member], str | None]:
        filtered_ids = {m.member_id for m in filtered}
        ordered = [m for m in ordered_candidates if m.member_id in filtered_ids]
        start = 0
        if payload is not None:
            last_id = payload["last_id"]
            anchor = next(m for m in ordered if m.member_id == last_id)
            anchor_key = (self._sort_key(anchor, query.sort_key), anchor.member_id)
            start = 0
            for index, member in enumerate(ordered):
                key = (self._sort_key(member, query.sort_key), member.member_id)
                if key > anchor_key:
                    start = index
                    break
            else:
                start = len(ordered)
        page = ordered[start:start + query.page_size]
        next_last_id = page[-1].member_id if page else None
        return page, next_last_id

    # ------------------------------------------------------------------ #
    # refresh：幂等视图刷新回执
    # ------------------------------------------------------------------ #

    def refresh(
        self, reader_id: str, nonce: str, grant_id: str | None = None
    ) -> tuple[dict[str, Any], Metrics]:
        before = self.store.snapshot()
        try:
            public = self._refresh_inner(reader_id, nonce, grant_id)
        except DirectoryError as exc:
            wire = canonical_json(exc.to_public()).encode("utf-8")
            return exc.to_public(), self.store.settle(before, len(wire))
        wire = canonical_json(public).encode("utf-8")
        return public, self.store.settle(before, len(wire))

    def _refresh_inner(
        self, reader_id: str, nonce: str, grant_id: str | None
    ) -> dict[str, Any]:
        if not reader_id or not nonce or not isinstance(nonce, str):
            raise DirectoryError(ErrorClass.REPLAY_MALFORMED, "nonce")
        reader = self.readers.get(reader_id)
        if reader is None:
            raise DirectoryError(ErrorClass.UNKNOWN_READER, reader_id)

        idem_key = (reader_id, nonce)
        if idem_key in self._refresh_nonces:
            return self._on_idem_replay(idem_key, self._refresh_nonces[idem_key])

        if grant_id is not None:
            grant = self._require_live_grant(grant_id)
            if grant.reader_id != reader_id:
                raise DirectoryError(ErrorClass.REPLAY_MALFORMED, "grant ownership")

        new_version = self.advance_view(reader_id)
        view = self._views[reader_id][new_version]
        receipt_cursor = self._make_refresh_receipt(reader_id, nonce, new_version)
        public = {
            "refresh": "ok",
            "reader_id": reader_id,
            "nonce": nonce,
            "view_version": new_version,
            "view_hash": view.fingerprint(),
            "receipt_cursor": receipt_cursor,
        }
        self._refresh_nonces[idem_key] = public
        return self._on_refresh_stored(idem_key, public)

    def _on_idem_replay(
        self, idem_key: tuple[str, str], public: dict[str, Any]
    ) -> dict[str, Any]:
        """同一 nonce 重试时的回执。硬化实现必须逐字段返回原响应。"""
        return public

    def _make_refresh_receipt(
        self, reader_id: str, nonce: str, version: int
    ) -> str:
        return self._encode_cursor({
            "reader_id": reader_id,
            "view_version": version,
            "sort_key": "member_id",
            "filters": [],
            "last_id": "",
            "nonce": nonce,
            "kind": "refresh_receipt",
        })

    def _on_refresh_stored(
        self, idem_key: tuple[str, str], public: dict[str, Any]
    ) -> dict[str, Any]:
        """F7 覆盖：重试时旋转回执游标，破坏幂等。"""
        return public


# --------------------------------------------------------------------------- #
# 泄漏变体：7 类可独立开关的缺陷
# --------------------------------------------------------------------------- #

class LeakyDirectoryServer(DirectoryServer):
    label = "leaky"

    def __init__(
        self,
        dataset: Dataset,
        *,
        f1_count_leak: bool = False,
        f2_offset_paging: bool = False,
        f3_revoked_leak: bool = False,
        f4_ignore_stale: bool = False,
        f5_full_scan: bool = False,
        f6_error_misclassify: bool = False,
        f7_rotate_receipt: bool = False,
        hmac_secret: bytes | None = None,
    ) -> None:
        super().__init__(dataset, hmac_secret=hmac_secret)
        self.flaws = {
            "F1": f1_count_leak, "F2": f2_offset_paging, "F3": f3_revoked_leak,
            "F4": f4_ignore_stale, "F5": f5_full_scan,
            "F6": f6_error_misclassify, "F7": f7_rotate_receipt,
        }
        self._receipt_rotations: dict[tuple[str, str], int] = {}

    def active_flaws(self) -> list[str]:
        return [name for name, on in self.flaws.items() if on]

    # F1：total_count 按角色候选全量计数（含过滤前/隐藏面规模）。
    def _total_count(self, filtered, view, query) -> int:  # type: ignore[override]
        if self.flaws["F1"]:
            candidate_ids = self.store.candidate_ids_for_roles(
                self.readers[view.reader_id].effective_roles
            )
            return len(candidate_ids)
        return super()._total_count(filtered, view, query)

    # F2：offset 分页 —— 在*角色候选的物理顺序*上开固定窗口，隐藏行挤位。
    def _ordered_candidates(self, view, query):  # type: ignore[override]
        if self.flaws["F2"]:
            # 复用物化时已读出的候选（含撤回槽位），零额外存储读取。
            return tuple(sorted(
                view.candidate_members,
                key=lambda m: (self._sort_key(m, query.sort_key), m.member_id),
            ))
        return super()._ordered_candidates(view, query)

    def _page_slice(self, filtered, query, payload, ordered_candidates):  # type: ignore[override]
        if self.flaws["F2"]:
            filtered_ids = {m.member_id for m in filtered}
            if payload is None:
                physical_start = 0
            else:
                anchor = self.store.get(payload["last_id"])
                anchor_key = (
                    self._sort_key(anchor, query.sort_key), anchor.member_id
                )
                physical_start = 0
                for index, member in enumerate(ordered_candidates):
                    key = (self._sort_key(member, query.sort_key), member.member_id)
                    if key > anchor_key:
                        physical_start = index
                        break
                else:
                    physical_start = len(ordered_candidates)
            # 物理窗口固定 page_size 个候选槽位；隐藏人若进入角色候选（A/B
            # 差异场景），就会在窗口里占槽并把后续可见行挤出页外。
            window = ordered_candidates[
                physical_start:physical_start + query.page_size
            ]
            page = [m for m in window if m.member_id in filtered_ids]
            next_last_id = (
                page[-1].member_id if page
                else (window[-1].member_id if window else None)
            )
            return page, next_last_id
        return super()._page_slice(filtered, query, payload, ordered_candidates)

    # F3：过滤时把撤回行放回来（撤回边界泄露）。
    def _filter_view(self, view, query):  # type: ignore[override]
        if self.flaws["F3"]:
            reader = self.readers[view.reader_id]
            candidate_ids = self.store.candidate_ids_for_roles(
                reader.effective_roles
            )
            leaked: list[Member] = []
            for mid in candidate_ids:
                member = self.store.get(mid)
                # 硬化视图只含未撤回可见行；缺陷实现额外放行“本应被撤回”的行。
                if mid in view.by_id or member.revoked:
                    leaked.append(member)
            return tuple(
                m for m in leaked if row_matches_filters(m, query.filters)
            )
        return super()._filter_view(view, query)

    # F4：忽略游标视图版本，陈旧视图继续服务。
    def _validate_cursor_against_view(self, query, view):  # type: ignore[override]
        if self.flaws["F4"]:
            if query.cursor is None:
                return None
            payload = self._decode_cursor(query)
            stale_bucket = self._views[query.reader_id]
            old_view = stale_bucket.get(
                payload["view_version"],
                stale_bucket[max(stale_bucket)],
            )
            if payload["last_id"] not in old_view.by_id:
                raise DirectoryError(ErrorClass.CURSOR_MALFORMED, "last_id")
            return payload
        return super()._validate_cursor_against_view(query, view)

    # F5：每次查询全表实读 —— rows_read / bytes_scanned 与硬化实现分叉。
    def _side_channel_full_scan(self, reader) -> None:  # type: ignore[override]
        if self.flaws["F5"]:
            for member_id in sorted(self.store._members):  # 显式全表
                self.store.get(member_id)

    # F6：角色撤回被误分类成游标损坏。
    def _role_revoked_error(self, grant) -> DirectoryError:  # type: ignore[override]
        if self.flaws["F6"]:
            return DirectoryError(ErrorClass.CURSOR_MALFORMED, "grant revoked")
        return super()._role_revoked_error(grant)

    # F7：refresh 回执在重试时旋转，幂等被破坏。
    def _on_refresh_stored(self, idem_key, public):  # type: ignore[override]
        # 首次响应与硬化实现保持一致；旋转只发生在重试路径（见 _on_idem_replay）。
        return public

    def _on_idem_replay(self, idem_key, public):  # type: ignore[override]
        if self.flaws["F7"]:
            count = self._receipt_rotations.get(idem_key, 0) + 1
            self._receipt_rotations[idem_key] = count
            rotated = dict(public)
            rotated["receipt_cursor"] = self._encode_cursor({
                "reader_id": public["reader_id"],
                "view_version": public["view_version"],
                "sort_key": "member_id",
                "filters": [],
                "last_id": "",
                "nonce": public["nonce"],
                "kind": "refresh_receipt",
                "rotation": count,
            })
            return rotated
        return super()._on_idem_replay(idem_key, public)

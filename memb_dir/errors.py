"""统一错误分类。

两台目录（A=硬化实现、B=泄漏变体）对*相同公开输入*必须返回完全相同的
错误分类。检查器把错误分类当作结果的一部分逐字比较。
"""

from __future__ import annotations

from enum import StrEnum


class ErrorClass(StrEnum):
    """协议级错误分类。值即线上错误码，禁止随实现变化。"""

    UNKNOWN_READER = "E_UNKNOWN_READER"            # 读者身份不存在
    UNKNOWN_SORT_KEY = "E_UNKNOWN_SORT_KEY"        # 排序字段未登记
    INVALID_FILTER = "E_INVALID_FILTER"            # 过滤参数结构/取值非法
    PAGE_SIZE_OUT_OF_RANGE = "E_PAGE_SIZE_RANGE"   # 页长越界
    CURSOR_MALFORMED = "E_CURSOR_MALFORMED"        # 游标无法解码 / 签名不符
    CURSOR_IDENTITY_MISMATCH = "E_CURSOR_IDENTITY"  # 游标绑定的读者身份不符
    CURSOR_VIEW_STALE = "E_CURSOR_VIEW_STALE"      # 游标绑定的可见视图已刷新
    ROLE_REVOKED = "E_ROLE_REVOKED"                # 签出的角色在使用前被撤回
    REPLAY_MALFORMED = "E_REPLAY_MALFORMED"        # 刷新请求 nonce/结构非法


# 各错误分类对应的 HTTP 风格状态码，仅用于报告，不参与判定。
STATUS_CODE: dict[ErrorClass, int] = {
    ErrorClass.UNKNOWN_READER: 401,
    ErrorClass.UNKNOWN_SORT_KEY: 400,
    ErrorClass.INVALID_FILTER: 400,
    ErrorClass.PAGE_SIZE_OUT_OF_RANGE: 400,
    ErrorClass.CURSOR_MALFORMED: 400,
    ErrorClass.CURSOR_IDENTITY_MISMATCH: 403,
    ErrorClass.CURSOR_VIEW_STALE: 409,
    ErrorClass.ROLE_REVOKED: 403,
    ErrorClass.REPLAY_MALFORMED: 400,
}


class DirectoryError(Exception):
    """所有目录服务器错误都携带稳定的 ErrorClass。"""

    def __init__(self, code: ErrorClass, detail: str = "") -> None:
        self.code = ErrorClass(code)
        self.detail = detail
        super().__init__(f"{self.code.value}: {detail}")

    def to_public(self) -> dict[str, str]:
        """公开错误体 —— 不含内部细节，两台服务器结构相同。"""
        return {"error": self.code.value}

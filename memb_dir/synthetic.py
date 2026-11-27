"""两种合成目录与 A/B 隐藏差异。

两个目录 A、B 只允许在*当前读者看不到*的成员、部门或标签上不同。
本模块提供：

* :func:`build_adversarial` —— 小型对抗目录：手工布置并列键、撤回成员与
  隐藏成员，专门用来打穿分页边界；
* :func:`build_large` —— 六万条多机构目录，角色/部门/标签按确定性伪随
  机生成；
* :func:`apply_hidden_mutation` —— 在 B 上只改动一名对目标读者不可见的
  隐藏人（新增 / 改部门 / 改标签 / 撤回）；
* :func:`assert_only_hidden_differences` —— 离线不变量校验：任何 A/B 差异
  行都必须对目标读者不可见，且该读者的可见公开投影必须完全相同。
"""

from __future__ import annotations

import random
from dataclasses import dataclass, replace
from typing import Iterable

from .model import Member, PublicRow, Reader

ROLES: tuple[str, ...] = (
    "role_eng", "role_hr", "role_fin", "role_audit",
    "role_sales", "role_support", "role_legal", "role_guest",
)

ORGS: tuple[str, ...] = (
    "org_alpha", "org_beta", "org_gamma", "org_delta", "org_epsilon",
)
DEPARTMENTS: tuple[str, ...] = (
    "dept_platform", "dept_payments", "dept_people", "dept_risk",
    "dept_growth", "dept_ops", "dept_legal",
)
TAGS: tuple[str, ...] = (
    "tag_red", "tag_blue", "tag_green", "tag_amber", "tag_clear",
)

# 六万条实验的目标读者：只持有 eng+support，制造足够大的不可见面。
LARGE_TARGET_READER = "reader_eng_support"


@dataclass(frozen=True, slots=True)
class Dataset:
    name: str
    members: tuple[Member, ...]
    readers: dict[str, Reader]
    roles: tuple[str, ...]
    organizations: tuple[str, ...]

    def by_id(self) -> dict[str, Member]:
        return {m.member_id: m for m in self.members}


def is_visible(member: Member, reader: Reader) -> bool:
    """可见性：未撤回 且 读者角色与成员 ACL 有交集。"""
    if member.revoked:
        return False
    return bool(member.allowed_roles & reader.effective_roles)


def visible_members(members: Iterable[Member], reader: Reader) -> tuple[Member, ...]:
    return tuple(m for m in members if is_visible(m, reader))


def visible_public_rows(members: Iterable[Member], reader: Reader) -> tuple[PublicRow, ...]:
    return tuple(m.public() for m in visible_members(members, reader))


# --------------------------------------------------------------------------- #
# 小型对抗目录
# --------------------------------------------------------------------------- #

def _small_readers() -> dict[str, Reader]:
    return {
        "ada": Reader("ada", frozenset({"role_eng"})),
        "hu": Reader("hu", frozenset({"role_hr"})),
        "fin": Reader("fin", frozenset({"role_fin"})),
        "boss": Reader("boss", frozenset({"role_eng", "role_hr", "role_fin", "role_audit"})),
        "guest": Reader("guest", frozenset({"role_guest"})),
    }


def build_adversarial() -> Dataset:
    """约 60 条记录，刻意制造：

    * 大量并列 name / department / tag（分页键并列）；
    * 撤回成员插在并列簇与过滤命中区间内部（过滤越过撤回边界）；
    * 仅 guest/audit 可见的隐藏成员（对 ada/hu/fin 不可见，供 A/B 差异）。
    """
    members: list[Member] = []
    seq = 0

    def add(name: str, dept: str, tag: str, roles: set[str], revoked: bool = False,
            hidden: bool = False, org: str = "org_alpha") -> None:
        nonlocal seq
        seq += 1
        members.append(Member(
            member_id=f"A{seq:03d}",
            organization=org,
            name=name,
            department=dept,
            tag=tag,
            allowed_roles=frozenset(roles),
            revoked=revoked,
            hidden=hidden,
        ))

    # 并列簇 1：同名 6 人，其中 2 人撤回，横跨 eng/hr，部门标签交错。
    tie_names = ["Alice Zhang", "Bob Li", "Carol Wu"]
    for name in tie_names:
        for i in range(6):
            role = "role_eng" if i % 2 == 0 else "role_hr"
            revoked = i in (1, 4)
            add(name, DEPARTMENTS[i % len(DEPARTMENTS)], TAGS[i % len(TAGS)],
                {role}, revoked=revoked)

    # 并列簇 2：同部门同标签 8 人，撤回成员夹在中间（过滤会越过撤回边界）。
    for i in range(8):
        add(f"Dev {i}", "dept_platform", "tag_blue",
            {"role_eng"}, revoked=(i in (2, 6)))

    # 财务簇：fin 可见，eng 不可见 —— 对 ada 是隐藏面。
    for i in range(6):
        add(f"Fin {i}", "dept_payments", TAGS[i % len(TAGS)],
            {"role_fin"}, revoked=(i == 5))

    # 纯隐藏簇：只有 guest 可见，所有主力读者都看不到 —— A/B 差异的安全区。
    for i in range(6):
        add(f"Ghost {i}", "dept_ops", "tag_clear",
            {"role_guest"}, hidden=True)

    # 审计簇：boss 可见、普通读者不可见。
    for i in range(5):
        add(f"Audit {i}", "dept_risk", "tag_amber",
            {"role_audit"}, revoked=(i == 0))

    # 跨机构 + 前缀过滤材料：name_prefix 过滤会同时命中可见与撤回行。
    for org in ORGS[:3]:
        for i in range(3):
            add(f"PrefixX {org[-1]}{i}", "dept_growth", "tag_green",
                {"role_eng", "role_sales"}, revoked=(i == 1), org=org)

    return Dataset(
        name="adversarial",
        members=tuple(members),
        readers=_small_readers(),
        roles=ROLES,
        organizations=ORGS,
    )


# --------------------------------------------------------------------------- #
# 六万条多机构目录
# --------------------------------------------------------------------------- #

_SYLLABLES = (
    "an", "bo", "chen", "du", "en", "fei", "guo", "hao", "jin", "kai",
    "lin", "ming", "nuo", "pan", "qi", "ran", "sen", "ting", "wei", "xu",
    "yan", "zhou",
)
_SURNAMES = ("Wang", "Li", "Zhang", "Chen", "Liu", "Yang", "Huang", "Zhao")


def _make_name(rng: random.Random) -> str:
    return f"{rng.choice(_SURNAMES)} {rng.choice(_SYLLABLES)}{rng.choice(_SYLLABLES)}"


def build_large(total: int = 60_000, seed: int = 20261128) -> Dataset:
    """确定性生成 total 条多机构成员记录。"""
    rng = random.Random(seed)
    members: list[Member] = []
    for index in range(total):
        role_count = rng.randint(1, 3)
        roles = frozenset(rng.sample(ROLES, role_count))
        members.append(Member(
            member_id=f"M{index:06d}",
            organization=ORGS[index % len(ORGS)],
            name=_make_name(rng),
            department=rng.choice(DEPARTMENTS),
            tag=rng.choice(TAGS),
            allowed_roles=roles,
            revoked=(rng.random() < 0.02),
        ))

    readers = {
        LARGE_TARGET_READER: Reader(
            LARGE_TARGET_READER, frozenset({"role_eng", "role_support"})
        ),
        "reader_hr": Reader("reader_hr", frozenset({"role_hr"})),
        "reader_boss": Reader("reader_boss", frozenset(ROLES)),
        "reader_guest": Reader("reader_guest", frozenset({"role_guest"})),
    }
    return Dataset(
        name=f"large-{total}",
        members=tuple(members),
        readers=readers,
        roles=ROLES,
        organizations=ORGS,
    )


# --------------------------------------------------------------------------- #
# A/B 隐藏差异
# --------------------------------------------------------------------------- #

HIDDEN_MUTATIONS: tuple[str, ...] = (
    "add_hidden",            # 新增一名隐藏人
    "mutate_department",     # 隐藏人换部门
    "mutate_tag",            # 隐藏人换标签
    "revoke_hidden",         # 隐藏人被撤回（越过撤回边界）
)

# F2 专用：新增一名“挂着读者角色、但已撤回”的成员 —— 它进入角色索引占槽，
# 却永远进不了可见视图，是 offset 物理分页能被挤位的精确原语。
F2_MUTATION = "add_revoked_candidate"


def _pick_hidden_member(members: tuple[Member, ...], reader: Reader,
                        rng: random.Random) -> Member:
    hidden_pool = [m for m in members if not is_visible(m, reader)]
    if not hidden_pool:
        raise ValueError("dataset has no member invisible to the target reader")
    return rng.choice(hidden_pool)


def apply_hidden_mutation(base: Dataset, reader_id: str, mode: str,
                          seed: int = 9917) -> Dataset:
    """返回 B 目录：与 A 仅差一名对 reader_id 不可见的成员。"""
    allowed = set(HIDDEN_MUTATIONS) | {F2_MUTATION}
    if mode not in allowed:
        raise ValueError(f"unknown mutation mode: {mode}")
    reader = base.readers[reader_id]
    rng = random.Random(seed)
    members = list(base.members)

    if mode == "add_hidden":
        # 新成员的 ACL 与目标读者角色完全不相交，且放进一个新部门/标签组合，
        # 确保即使过滤条件指向该部门，目标读者也仍然看不到。
        disjoint = tuple(r for r in base.roles if r not in reader.effective_roles)
        new_id = f"H{seed:05d}"
        ghost = Member(
            member_id=new_id,
            organization=base.organizations[0],
            name="Hidden One",
            department="dept_secret",
            tag="tag_ultraviolet",
            allowed_roles=frozenset(rng.sample(disjoint, min(2, len(disjoint)))),
            hidden=True,
        )
        members.append(ghost)
    elif mode == F2_MUTATION:
        # 挂读者角色但已撤回：进角色索引（占 offset 槽位），永不进可见视图。
        new_id = f"R{seed:05d}"
        revoked_candidate = Member(
            member_id=new_id,
            organization=base.organizations[0],
            name="Revoked Slot",
            department="dept_platform",
            tag="tag_blue",
            allowed_roles=frozenset(
                rng.sample(tuple(reader.effective_roles), 1)
            ),
            revoked=True,
            hidden=True,
        )
        members.append(revoked_candidate)
    else:
        target = _pick_hidden_member(tuple(members), reader, rng)
        if mode == "mutate_department":
            new_dept = next(d for d in DEPARTMENTS if d != target.department)
            updated = replace(target, department=new_dept, hidden=True)
        elif mode == "mutate_tag":
            new_tag = next(t for t in TAGS if t != target.tag)
            updated = replace(target, tag=new_tag, hidden=True)
        else:  # revoke_hidden
            updated = replace(target, revoked=True, hidden=True)
        members = [updated if m.member_id == target.member_id else m for m in members]

    return Dataset(
        name=f"{base.name}::{reader_id}::{mode}",
        members=tuple(members),
        readers=dict(base.readers),
        roles=base.roles,
        organizations=base.organizations,
    )


def assert_only_hidden_differences(ds_a: Dataset, ds_b: Dataset,
                                   reader: Reader) -> dict[str, object]:
    """不变量：A/B 的任何成员级差异都必须对 reader 不可见。

    返回差异摘要（供报告使用）。若发现可见差异则直接抛 AssertionError。
    """
    map_a = ds_a.by_id()
    map_b = ds_b.by_id()
    added = sorted(set(map_b) - set(map_a))
    removed = sorted(set(map_a) - set(map_b))
    changed: list[str] = []

    for member_id in sorted(set(map_a) & set(map_b)):
        if map_a[member_id] != map_b[member_id]:
            changed.append(member_id)

    for member_id in added:
        assert not is_visible(map_b[member_id], reader), (
            f"invariant violated: added member {member_id} is visible to {reader.reader_id}"
        )
    for member_id in removed:
        assert not is_visible(map_a[member_id], reader), (
            f"invariant violated: removed member {member_id} was visible to {reader.reader_id}"
        )
    for member_id in changed:
        assert not is_visible(map_a[member_id], reader), (
            f"invariant violated: changed member {member_id} visible in A to {reader.reader_id}"
        )
        assert not is_visible(map_b[member_id], reader), (
            f"invariant violated: changed member {member_id} visible in B to {reader.reader_id}"
        )

    rows_a = visible_public_rows(ds_a.members, reader)
    rows_b = visible_public_rows(ds_b.members, reader)
    assert rows_a == rows_b, "visible public projection diverged"

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "visible_row_count": len(rows_a),
        "total_a": len(ds_a.members),
        "total_b": len(ds_b.members),
    }

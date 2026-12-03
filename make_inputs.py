# -*- coding: utf-8 -*-
"""确定性合成输入生成器（仅标准库，无随机源）。

产出：
  data/keystore.json     离线密钥库（light 与 heavy 两类 key_id）
  data/small_input.json  小数据：可逐一手算的许可证与声明
  data/large_input.json  结构化大输入：多保管组/多来源 + 注入缺陷

所有密钥与标识均由 hashlib 派生，重复运行逐字节一致，便于独立重算。
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Dict, List, Tuple

from auditvalidator import canonical, hmac_hex, license_canonical

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

# 求值时刻固定；小数据窗口围绕它设计
EPOCH = 1_000_000
PURPOSES = ("marketing", "analytics", "research", "audit_log")


def _derive_key(seed: str) -> str:
    """由种子确定性派生 32 字节 HMAC 密钥（hex）。"""
    return hashlib.sha256(("key-derivation\x1f" + seed).encode("utf-8")).hexdigest()


def _sign(lic: dict, keys: Dict[str, str]) -> dict:
    lic = dict(lic)
    lic["sig"] = hmac_hex(bytes.fromhex(keys[lic["key_id"]]),
                          license_canonical(lic))
    return lic


def _write(name: str, obj) -> str:
    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    return path


# ---------------------------------------------------------------------------
# 密钥库
# ---------------------------------------------------------------------------

def build_keystore() -> Tuple[Dict[str, str], dict]:
    """返回 (key_id->hex, 元信息)。

    light 密钥只签 1 份许可证（撤回闭包小）；heavy 密钥被许多节点共享
    （撤回闭包大），用于“更换一项撤回”的重查规模对比。
    """
    keys: Dict[str, str] = {}
    meta = {"light": [], "heavy": []}
    # light 池足够大：大输入每份走 light 的许可证都能拿到独立密钥，
    # 撤回任意一把 light 的闭包严格局部化
    for i in range(512):
        kid = "key-light-%03d" % i
        keys[kid] = _derive_key(kid)
        meta["light"].append(kid)
    for i in range(4):
        kid = "key-heavy-%02d" % i
        keys[kid] = _derive_key(kid)
        meta["heavy"].append(kid)
    return keys, meta


# ---------------------------------------------------------------------------
# 小数据（手算基线）
# ---------------------------------------------------------------------------

def build_small(keys: Dict[str, str]) -> dict:
    """构造小数据。预期结论见模块末尾 EXPECTED 注释。"""
    subj_a, subj_b, subj_c, subj_d, subj_e = (
        "subject-alpha", "subject-bravo", "subject-charlie",
        "subject-delta", "subject-echo")
    g1, g2 = "custody-north", "custody-south"
    window = (EPOCH - 100, EPOCH + 100)

    raw = [
        # A：两份独立来源分别覆盖两个用途 -> 联合可获准
        dict(id="L01", subject=subj_a, custodian=g1, source_id="src-A1",
             key_id="key-light-000", purposes=["marketing"],
             nbf=window[0], exp=window[1]),
        dict(id="L02", subject=subj_a, custodian=g1, source_id="src-A2",
             key_id="key-light-001", purposes=["analytics"],
             nbf=window[0], exp=window[1]),

        # B：两个用途只有同一个来源 -> 联合不获准（独立性失败）
        dict(id="L03", subject=subj_b, custodian=g1, source_id="src-B1",
             key_id="key-light-002", purposes=["marketing"],
             nbf=window[0], exp=window[1]),
        dict(id="L04", subject=subj_b, custodian=g1, source_id="src-B1",
             key_id="key-light-003", purposes=["analytics"],
             nbf=window[0], exp=window[1]),

        # C：第二来源落在另一个保管组 -> 组边界拒绝，联合不获准
        dict(id="L05", subject=subj_c, custodian=g1, source_id="src-C1",
             key_id="key-light-004", purposes=["marketing"],
             nbf=window[0], exp=window[1]),
        dict(id="L06", subject=subj_c, custodian=g2, source_id="src-C2",
             key_id="key-light-005", purposes=["analytics"],
             nbf=window[0], exp=window[1]),

        # D：单份许可证直接覆盖联合用途 -> 非“压缩新增”，且可获准
        dict(id="L07", subject=subj_d, custodian=g1, source_id="src-D1",
             key_id="key-light-006", purposes=["marketing", "analytics"],
             nbf=window[0], exp=window[1]),

        # E：来源独立且同组，但第二份在求值时刻已过期 -> 联合不获准
        dict(id="L08", subject=subj_e, custodian=g1, source_id="src-E1",
             key_id="key-light-007", purposes=["marketing"],
             nbf=window[0], exp=window[1]),
        dict(id="L09", subject=subj_e, custodian=g1, source_id="src-E2",
             key_id="key-light-008", purposes=["analytics"],
             nbf=EPOCH - 500, exp=EPOCH - 200),

        # A 的第三个用途只有一个来源，且没有任何许可证覆盖 research
        # F：完全无许可证支撑的主体
        # G：签名损坏的许可证
        dict(id="L10", subject=subj_a, custodian=g1, source_id="src-A3",
             key_id="key-light-009", purposes=["research"],
             nbf=window[0], exp=window[1]),
        dict(id="L11", subject="subject-golf", custodian=g1,
             source_id="src-G1", key_id="key-light-010",
             purposes=["marketing"], nbf=window[0], exp=window[1]),
    ]
    licenses = [_sign(lic, keys) for lic in raw]
    # 损坏 L11 的签章（翻转最后一个 hex 字符）
    bad = dict(licenses[10])
    bad["sig"] = bad["sig"][:-1] + ("0" if bad["sig"][-1] != "0" else "1")
    licenses[10] = bad

    claims = [
        dict(subject=subj_a, custodian=g1,
             purposes=["marketing", "analytics"]),       # 新增且获准
        dict(subject=subj_b, custodian=g1,
             purposes=["marketing", "analytics"]),       # 新增未获准：单来源
        dict(subject=subj_c, custodian=g1,
             purposes=["marketing", "analytics"]),       # 新增未获准：跨组
        dict(subject=subj_d, custodian=g1,
             purposes=["marketing", "analytics"]),       # 非新增，获准
        dict(subject=subj_e, custodian=g1,
             purposes=["marketing", "analytics"]),       # 新增未获准：过期
        dict(subject=subj_a, custodian=g1,
             purposes=["research"]),                     # 单用途，L10 既有授予
        dict(subject="subject-foxtrot", custodian=g1,
             purposes=["marketing"]),                    # 新增未获准：无许可证
        dict(subject="subject-golf", custodian=g1,
             purposes=["marketing"]),                    # 新增未获准：坏签
    ]
    return {
        "name": "small-handcheckable",
        "epoch": EPOCH,
        "pseudo_salt": "small-salt",
        "licenses": licenses,
        "claims": claims,
        "expected_unapproved_new": [
            ["subject-bravo", "custody-north",
             ["analytics", "marketing"]],
            ["subject-charlie", "custody-north",
             ["analytics", "marketing"]],
            ["subject-echo", "custody-north",
             ["analytics", "marketing"]],
            ["subject-foxtrot", "custody-north", ["marketing"]],
            ["subject-golf", "custody-north", ["marketing"]],
        ],
        "expected_approved_new": [
            ["subject-alpha", "custody-north",
             ["analytics", "marketing"]],
        ],
        "revocation_cases": [
            {"key_id": "key-light-000", "expect_invalidates": ["subject-alpha"]},
            {"key_id": "key-light-006", "expect_invalidates": []},
        ],
    }


# ---------------------------------------------------------------------------
# 结构化大输入
# ---------------------------------------------------------------------------

def build_large(keys: Dict[str, str]) -> dict:
    """多保管组网格。每个主体在其保管组内拥有若干用途的来源证据。

    结构：
      - 8 个保管组，每组 6 个健壮主体（冗余双来源，撤回局部化演示）
        与 4 个脆弱主体（分别命中过期/坏签/跨组/单来源缺陷）
      - 常规来源用 light 密钥；每个保管组再用 1 把 heavy 密钥签发一批
        横向许可证，使 heavy 撤回闭包远大于 light
      - 确定性注入缺陷：过期、坏签、跨组来源、单来源联合、无支撑主体
    """
    groups = ["custody-g%02d" % i for i in range(8)]
    subjects = ["entity-%02d-%02d" % (gi, si) for gi in range(8)
                for si in range(6)]
    # 脆弱主体（每组 4 个，命名即缺陷类型）
    fragile_kinds = ("expired", "corrupt", "crossgrp", "singlesrc")
    fragile = ["entity-%02d-f-%s" % (gi, k)
               for gi in range(8) for k in fragile_kinds]
    licenses: List[dict] = []
    lic_seq = 0
    light_seq = 0
    src_seq = 0

    def next_light() -> str:
        nonlocal light_seq
        kid = "key-light-%03d" % (light_seq % 512)
        light_seq += 1
        return kid

    def next_source() -> str:
        # 来源标识与主体解耦：只发顺序号，证明束公开 source_id 也不泄露主体
        nonlocal src_seq
        src_seq += 1
        return "src-%04d" % src_seq

    def add(subject, custodian, key_id, purposes, nbf, exp,
            corrupt=False, source=None):
        nonlocal lic_seq
        lic_seq += 1
        lic = dict(id="B%04d" % lic_seq, subject=subject,
                   custodian=custodian,
                   source_id=source if source is not None else next_source(),
                   key_id=key_id,
                   purposes=list(purposes), nbf=nbf, exp=exp)
        signed = _sign(lic, keys)
        if corrupt:
            signed["sig"] = signed["sig"][:-1] + (
                "0" if signed["sig"][-1] != "0" else "1")
        licenses.append(signed)

    for gi, group in enumerate(groups):
        heavy = "key-heavy-%02d" % (gi % 4)
        group_subjects = subjects[gi * 6:(gi + 1) * 6]
        for si, subject in enumerate(group_subjects):
            # 每个用途两份独立来源（source_id 全局唯一）；其中一份周期性
            # 汇聚到 heavy 密钥，另一份始终取用独立 light 密钥（撤回局部化）
            for pi, purpose in enumerate(PURPOSES[:3]):
                add(subject, group, next_light(),
                    [purpose], EPOCH - 100, EPOCH + 100)
                if (si + pi) % 2 == 0:
                    add(subject, group, heavy,
                        [purpose], EPOCH - 100, EPOCH + 100)
                else:
                    add(subject, group, next_light(),
                        [purpose], EPOCH - 100, EPOCH + 100)

        # 脆弱主体：每个主体的两用途联合都因一类缺陷而不获准
        f_exp, f_cor, f_xgrp, f_one = [
            "entity-%02d-f-%s" % (gi, k) for k in fragile_kinds]
        m, a = PURPOSES[0], PURPOSES[1]

        # 缺陷 1：analytics 的唯一来源已过期 -> 联合在该用途上无存活来源
        add(f_exp, group, next_light(), [m], EPOCH - 100, EPOCH + 100)
        add(f_exp, group, next_light(), [a], EPOCH - 900, EPOCH - 300)

        # 缺陷 2：marketing 的唯一来源签章损坏 -> 该用途无可采信许可证
        add(f_cor, group, next_light(), [m], EPOCH - 100, EPOCH + 100,
            corrupt=True)
        add(f_cor, group, next_light(), [a], EPOCH - 100, EPOCH + 100)

        # 缺陷 3：analytics 的来源落在相邻保管组 -> 组边界拒绝
        other = groups[(gi + 1) % len(groups)]
        add(f_xgrp, group, next_light(), [m], EPOCH - 100, EPOCH + 100)
        add(f_xgrp, other, next_light(), [a], EPOCH - 100, EPOCH + 100)

        # 缺陷 4：两用途都存活但只来自同一个 source_id -> 独立性失败
        shared_src = next_source()
        add(f_one, group, next_light(), [m], EPOCH - 100, EPOCH + 100,
            source=shared_src)
        add(f_one, group, next_light(), [a], EPOCH - 100, EPOCH + 100,
            source=shared_src)

    # 声明：每个健壮主体都声明一个两用途联合；再注入单用途与三用途声明；
    # 4 类脆弱主体各声明一个两用途联合（预期全部未获准）；最后是无支撑声明
    claims: List[dict] = []
    for gi, group in enumerate(groups):
        for subject in subjects[gi * 6:(gi + 1) * 6]:
            claims.append(dict(subject=subject, custodian=group,
                               purposes=[PURPOSES[0], PURPOSES[1]]))
        # 三用途联合：来源更难齐备
        claims.append(dict(subject=subjects[gi * 6 + 3], custodian=group,
                           purposes=list(PURPOSES[:3])))
        # 单用途声明（一个存活来源即获准）
        claims.append(dict(subject=subjects[gi * 6 + 4], custodian=group,
                           purposes=[PURPOSES[0]]))
        # 脆弱主体的两用途联合
        for k in fragile_kinds:
            claims.append(dict(subject="entity-%02d-f-%s" % (gi, k),
                               custodian=group,
                               purposes=[PURPOSES[0], PURPOSES[1]]))
        # 无支撑声明：不存在的主体
        claims.append(dict(subject="ghost-%02d" % gi, custodian=group,
                           purposes=[PURPOSES[0]]))

    return {
        "name": "large-structured",
        "epoch": EPOCH,
        "pseudo_salt": "large-salt",
        "licenses": licenses,
        "claims": claims,
        "injected_defects": {
            "f-expired": "entity-gXX-f-expired：analytics 唯一来源已过期",
            "f-corrupt": "entity-gXX-f-corrupt：marketing 唯一来源签章损坏",
            "f-crossgrp": "entity-gXX-f-crossgrp：analytics 来源在相邻保管组",
            "f-singlesrc": "entity-gXX-f-singlesrc：两用途只来自同一 source_id",
            "ghost": "ghost-gXX：无任何许可证",
        },
        "revocation_comparison": {
            "light": "key-light-000",
            "heavy": "key-heavy-00",
        },
    }


def main() -> None:
    keys, key_meta = build_keystore()
    _write("keystore.json", {"schema": "hmac-keystore/1", "keys": keys,
                             "meta": key_meta})
    small = build_small(keys)
    large = build_large(keys)
    p1 = _write("small_input.json", small)
    p2 = _write("large_input.json", large)
    print("wrote", p1)
    print("wrote", p2)
    print("wrote", os.path.join(DATA_DIR, "keystore.json"))
    print("small: %d licenses, %d claims"
          % (len(small["licenses"]), len(small["claims"])))
    print("large: %d licenses, %d claims"
          % (len(large["licenses"]), len(large["claims"])))
    print("canonical self-check:",
          hashlib.sha256(canonical(keys).encode()).hexdigest()[:12])


if __name__ == "__main__":
    main()

# 小数据手算基线（epoch=1000000）：
#   获准的新增联合：alpha(marketing,analytics)
#   未获准新增：bravo(单来源)、charlie(跨组)、echo(第二来源过期)、
#               foxtrot(无许可证)、golf(坏签)
#   delta 的联合由 L07 单证覆盖、alpha 的 research 由 L10 单证覆盖 -> 均非新增
#   撤回 key-light-000 -> 仅 alpha 的联合证明失效；delta 等不受影响

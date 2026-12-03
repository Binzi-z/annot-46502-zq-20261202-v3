# -*- coding: utf-8 -*-
"""跨代审计许可证离线验证器（仅使用 Python 标准库）。

领域模型
========
一批合成审计数据出仓时附带 *许可证* license，许可证声明：
  - subject   原始主体（仅出现在原始输入与本地映射中，证明束内不暴露）
  - custodian 保管组；许可证只能在同一保管组内归并
  - source_id 签章来源；不同 source_id 互为相互独立的来源证据
  - key_id    签章所用密钥（撤回以 key_id 为单位）
  - purposes  允许披露用途列表
  - nbf / exp 时限（nbf=not-before，exp=expire，求值时刻 epoch 满足 nbf<=epoch<exp）
  - sig       对许可证规范字节的 HMAC-SHA256（hex），密钥来自离线密钥库

压缩后的 *声明* claim 给出披露元组 (subject, custodian, purposes)。

规则
====
1. 许可证只能在同一保管组、同一主体内归并。
2. 单用途披露至少需要 1 个当前有效来源；两个用途共同出现时，必须保有
   2 项相互独立（source_id 不同）的来源证据，且每个用途都被覆盖。
3. 时限按求值时刻 epoch 判定；签名非法的许可证永不采信。
4. 撤回一份签章（按 key_id）只使依赖它的证明失效——通过内容寻址 DAG 的
   反向闭包精确计算重查节点，未触及的节点结论与哈希保持不变。
5. 证明束只含主体假名（带盐 HMAC）与主体哈希（SHA-256 原像不可逆），
   不含原始主体标识，可由原始输入与密钥库独立重算复核。
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

# ---------------------------------------------------------------------------
# 规范编码与摘要原语
# ---------------------------------------------------------------------------

CANON_KWARGS = dict(sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def canonical(obj) -> str:
    """确定性 JSON 规范编码：键排序、无空白、非 ASCII 转义。"""
    return json.dumps(obj, **CANON_KWARGS)


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def license_canonical(lic: dict) -> str:
    """许可证的待签规范字节：排除 sig 字段本身。"""
    payload = {k: v for k, v in lic.items() if k != "sig"}
    return canonical(payload)


def subject_hash(subject: str) -> str:
    """主体单向哈希：证明束中可稳定指代主体但无法反推原值。"""
    return sha256_hex(("subject\x1f" + subject).encode("utf-8"))


def pseudonym(subject: str, salt: str = "") -> str:
    """主体假名：带盐 HMAC，同一主体在同一证明束内得到稳定短码。"""
    digest = hmac_hex(("pseudo-salt\x1f" + salt).encode("utf-8"),
                      "subject\x1f" + subject)
    return "PSU-" + digest[:16]


# ---------------------------------------------------------------------------
# 错误类型
# ---------------------------------------------------------------------------

class ValidationError(ValueError):
    """输入结构或引用关系不合法。"""


# ---------------------------------------------------------------------------
# 离线密钥库与签章校验
# ---------------------------------------------------------------------------

class Keystore:
    """离线对称密钥库：key_id -> base64/hex 密钥（这里统一 hex）。

    验证器只持有公钥性质的验证材料；本合成场景用 HMAC 对称方案，
    密钥库文件与待验数据分开保管，验证全程离线。
    """

    def __init__(self, keys: Dict[str, str]):
        self._keys: Dict[str, bytes] = {}
        for kid, kval in keys.items():
            if not isinstance(kid, str) or not isinstance(kval, str):
                raise ValidationError("密钥库条目必须为字符串键值")
            try:
                self._keys[kid] = bytes.fromhex(kval)
            except ValueError as exc:
                raise ValidationError(f"密钥 {kid} 不是合法 hex") from exc

    @classmethod
    def load(cls, path) -> "Keystore":
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or "keys" not in data:
            raise ValidationError("密钥库文件需为含 keys 字段的对象")
        return cls(data["keys"])

    def key_ids(self) -> List[str]:
        return sorted(self._keys)

    def has_key(self, key_id: str) -> bool:
        return key_id in self._keys

    def verify_license(self, lic: dict) -> bool:
        """重算 HMAC 并常量时间比较；缺密钥或缺签章一律判 False。"""
        kid = lic.get("key_id")
        sig = lic.get("sig")
        if not isinstance(kid, str) or not isinstance(sig, str):
            return False
        key = self._keys.get(kid)
        if key is None:
            return False
        expected = hmac_hex(key, license_canonical(lic))
        return hmac.compare_digest(expected, sig.lower())


# ---------------------------------------------------------------------------
# 输入校验
# ---------------------------------------------------------------------------

LIC_REQUIRED = ("id", "subject", "custodian", "source_id", "key_id",
                "purposes", "nbf", "exp")
CLAIM_REQUIRED = ("subject", "custodian", "purposes")


def _validate_license(lic: dict) -> None:
    for f in LIC_REQUIRED:
        if f not in lic:
            raise ValidationError(f"许可证缺少字段 {f}")
    if "sig" not in lic:
        raise ValidationError(f"许可证 {lic.get('id')} 缺少签章 sig")
    if not isinstance(lic["purposes"], list) or not lic["purposes"]:
        raise ValidationError(f"许可证 {lic['id']} 的 purposes 必须为非空列表")
    if any(not isinstance(p, str) for p in lic["purposes"]):
        raise ValidationError(f"许可证 {lic['id']} 的用途必须为字符串")
    if not isinstance(lic["nbf"], int) or not isinstance(lic["exp"], int):
        raise ValidationError(f"许可证 {lic['id']} 的 nbf/exp 必须为整数")
    if lic["nbf"] >= lic["exp"]:
        raise ValidationError(f"许可证 {lic['id']} 的时限不合法（nbf>=exp）")


def _validate_claim(c: dict) -> None:
    for f in CLAIM_REQUIRED:
        if f not in c:
            raise ValidationError(f"披露元组缺少字段 {f}")
    if not isinstance(c["purposes"], list) or not c["purposes"]:
        raise ValidationError("披露元组的 purposes 必须为非空列表")
    if any(not isinstance(p, str) for p in c["purposes"]):
        raise ValidationError("披露元组的用途必须为字符串")
    if len(set(c["purposes"])) != len(c["purposes"]):
        raise ValidationError(f"披露元组 {c} 存在重复用途")


def parse_inputs(licenses: List[dict], claims: List[dict]):
    """校验并去重，返回 (licenses, claims, 重复声明计数)。"""
    if not isinstance(licenses, list) or not isinstance(claims, list):
        raise ValidationError("licenses 与 claims 必须为列表")
    seen_lic = set()
    for lic in licenses:
        _validate_license(lic)
        if lic["id"] in seen_lic:
            raise ValidationError(f"许可证 id 重复：{lic['id']}")
        seen_lic.add(lic["id"])
    seen_claim = set()
    dup = 0
    unique_claims: List[dict] = []
    for c in claims:
        _validate_claim(c)
        key = (c["subject"], c["custodian"], tuple(sorted(c["purposes"])))
        if key in seen_claim:
            dup += 1
            continue
        seen_claim.add(key)
        unique_claims.append(c)
    return list(licenses), unique_claims, dup


# ---------------------------------------------------------------------------
# 内容寻址证明 DAG
# ---------------------------------------------------------------------------
# 节点类型：
#   L    许可证节点（签章+时限的归并叶子）
#   V    单用途证据节点（对某个 (主体,保管组,用途) 的来源独立性判定）
#   J    联合披露节点（一个声明的多个用途，要求各自的 V 同时成立）
#   R    声明结果节点（披露元组级结论）
#   TOP  根节点（按求值时刻绑定当前撤回状态）
#
# L/V/J/R 的节点哈希只由结构内容决定，与撤回状态无关：相同输入必然得到
# 相同节点并精确共享；撤回只改变节点在某一 epoch 的 *结论* 与 TOP 根哈希。

NODE_L, NODE_V, NODE_J, NODE_R, NODE_TOP = "L", "V", "J", "R", "TOP"


@dataclass
class Node:
    nid: str
    kind: str
    inputs: dict                 # 决定结构哈希的规范内容
    edges: List[str] = field(default_factory=list)
    struct_hash: str = ""

    def __post_init__(self):
        if not self.struct_hash:
            self.struct_hash = sha256_hex(
                canonical({"kind": self.kind, "inputs": self.inputs}))
            if not self.nid:
                self.nid = self.kind + "-" + self.struct_hash[:16]


@dataclass
class _LNodeMeta:
    lic_id: str
    subject: str
    subject_h: str
    custodian: str
    source_id: str
    key_id: str
    purposes: Tuple[str, ...]
    nbf: int
    exp: int
    sig_valid: bool


@dataclass
class _VNodeMeta:
    subject: str
    subject_h: str
    custodian: str
    purpose: str
    matched_license_ids: List[str]
    eligible_license_ids: List[str]   # 结构上可采信（签名合法、同组同主体）
    struct_reason: str                # 与 epoch 无关的落选原因


@dataclass
class _JNodeMeta:
    subject: str
    subject_h: str
    custodian: str
    purposes: Tuple[str, ...]
    v_nodes: List[str]


@dataclass
class _RNodeMeta:
    subject: str
    subject_h: str
    custodian: str
    purposes: Tuple[str, ...]
    key_dependency: List[str]


class AuditDAG:
    """构建并求值许可证归并证明 DAG。"""

    def __init__(self, licenses: List[dict], claims: List[dict],
                 keystore: Keystore):
        self.keystore = keystore
        self.licenses = licenses
        self.claims = claims
        self.nodes: "OrderedDict[str, Node]" = OrderedDict()
        self.l_meta: Dict[str, _LNodeMeta] = {}
        self.v_meta: Dict[str, _VNodeMeta] = {}
        self.j_meta: Dict[str, _JNodeMeta] = {}
        self.r_meta: Dict[str, _RNodeMeta] = {}
        # 许可证 id -> L 节点 id
        self.lic_to_node: Dict[str, str] = {}
        # (主体哈希, 保管组, 用途) -> V 节点 id（精确共享的核心索引）
        self.v_index: Dict[Tuple[str, str, str], str] = {}
        # 披露元组键 -> R 节点 id
        self.r_index: Dict[Tuple[str, str, Tuple[str, ...]], str] = {}
        self.revoked_key_ids: set = set()
        self.epoch: Optional[int] = None
        # 每轮求值结论缓存：nid -> bool
        self.verdicts: Dict[str, bool] = {}
        self.top_id: Optional[str] = None
        self._build()

    # ----- 构建 -----------------------------------------------------------

    def _add_node(self, kind: str, inputs: dict, edges: List[str],
                  nid: Optional[str] = None) -> str:
        node = Node(nid or "", kind, inputs, sorted(edges))
        if node.nid in self.nodes:
            return node.nid  # 内容寻址：同内容即同节点，精确共享
        self.nodes[node.nid] = node
        return node.nid

    def _build(self) -> None:
        # 1) 许可证叶子节点
        for lic in self.licenses:
            sig_valid = self.keystore.verify_license(lic)
            sh = subject_hash(lic["subject"])
            meta = _LNodeMeta(
                lic_id=lic["id"], subject=lic["subject"], subject_h=sh,
                custodian=lic["custodian"], source_id=lic["source_id"],
                key_id=lic["key_id"], purposes=tuple(sorted(lic["purposes"])),
                nbf=lic["nbf"], exp=lic["exp"], sig_valid=sig_valid)
            inputs = {
                "license_canonical": json.loads(license_canonical(lic)),
                "subject_hash": sh,
                "sig_valid": sig_valid,
            }
            nid = self._add_node(NODE_L, inputs, [])
            self.l_meta[nid] = meta
            self.lic_to_node[lic["id"]] = nid

        # 2) 每个声明拆出单用途 V 节点，再组 J 与 R
        for claim in self.claims:
            self._build_claim(claim)

        # 3) 根节点（结构部分；epoch 与撤回在求值时绑定进根哈希）
        r_ids = sorted(self.r_index.values())
        top_inputs = {"r_nodes": [self.nodes[r].struct_hash for r in r_ids]}
        self.top_id = self._add_node(NODE_TOP, top_inputs, r_ids)

    def _eligible_licenses(self, subject_h: str, custodian: str,
                           purpose: str) -> Tuple[List[str], List[str], str]:
        """返回 (匹配的许可证, 结构可采信许可证, 结构落选原因)。"""
        matched: List[str] = []
        eligible: List[str] = []
        saw_wrong_group = False
        for nid, meta in self.l_meta.items():
            if meta.subject_h != subject_h or purpose not in meta.purposes:
                continue
            matched.append(meta.lic_id)
            if meta.custodian != custodian:
                saw_wrong_group = True
                continue
            if not meta.sig_valid:
                continue
            eligible.append(meta.lic_id)
        if not matched:
            return matched, eligible, "no_license_covers_purpose"
        if saw_wrong_group and not eligible:
            return matched, eligible, "custodian_group_boundary"
        if matched and not eligible:
            return matched, eligible, "bad_or_missing_signature"
        return matched, eligible, "ok"

    def _v_node(self, subject: str, subject_h: str, custodian: str,
                purpose: str) -> str:
        key = (subject_h, custodian, purpose)
        cached = self.v_index.get(key)
        if cached is not None:
            return cached
        matched, eligible, reason = self._eligible_licenses(
            subject_h, custodian, purpose)
        edges = [self.lic_to_node[i] for i in matched]
        inputs = {
            "subject_hash": subject_h,
            "custodian": custodian,
            "purpose": purpose,
            "matched_licenses": sorted(matched),
            "eligible_licenses": sorted(eligible),
            "struct_reason": reason,
        }
        nid = self._add_node(NODE_V, inputs, edges)
        self.v_meta[nid] = _VNodeMeta(
            subject=subject, subject_h=subject_h, custodian=custodian,
            purpose=purpose, matched_license_ids=sorted(matched),
            eligible_license_ids=sorted(eligible), struct_reason=reason)
        self.v_index[key] = nid
        return nid

    def _build_claim(self, claim: dict) -> None:
        subject = claim["subject"]
        custodian = claim["custodian"]
        purposes = tuple(sorted(claim["purposes"]))
        sh = subject_hash(subject)

        v_ids: List[str] = []
        for purpose in purposes:
            v_ids.append(self._v_node(subject, sh, custodian, purpose))

        # J：联合披露，所有用途的 V 必须同时成立
        j_inputs = {
            "subject_hash": sh,
            "custodian": custodian,
            "purposes": list(purposes),
            "v_nodes": [self.nodes[v].struct_hash for v in v_ids],
        }
        j_id = self._add_node(NODE_J, j_inputs, v_ids)
        self.j_meta[j_id] = _JNodeMeta(
            subject=subject, subject_h=sh, custodian=custodian,
            purposes=purposes, v_nodes=v_ids)

        key_dep = sorted({
            self.l_meta[self.lic_to_node[lid]].key_id
            for v in v_ids
            for lid in self.v_meta[v].eligible_license_ids
        })
        r_inputs = {
            "subject_hash": sh,
            "custodian": custodian,
            "purposes": list(purposes),
            "j_node": self.nodes[j_id].struct_hash,
            "key_dependency": key_dep,
        }
        r_id = self._add_node(NODE_R, r_inputs, [j_id])
        self.r_meta[r_id] = _RNodeMeta(
            subject=subject, subject_h=sh, custodian=custodian,
            purposes=purposes, key_dependency=key_dep)
        self.r_index[(subject, custodian, purposes)] = r_id

    # ----- 求值 -----------------------------------------------------------

    def _l_live(self, nid: str, epoch: int) -> Tuple[bool, str]:
        m = self.l_meta[nid]
        if not m.sig_valid:
            return False, "bad_signature"
        if m.key_id in self.revoked_key_ids:
            return False, "key_revoked"
        if epoch < m.nbf:
            return False, "not_before"
        if epoch >= m.exp:
            return False, "expired"
        return True, "live"

    def evaluate(self, epoch: int,
                 revoked_key_ids: Optional[Iterable[str]] = None) -> Dict[str, bool]:
        """在给定求值时刻与撤回集合下求全部节点结论，并生成根哈希。"""
        self.epoch = epoch
        self.revoked_key_ids = set(revoked_key_ids or ())
        verdicts: Dict[str, bool] = {}
        # 拓扑：L -> V -> J -> R -> TOP（构建顺序天然满足）
        for nid, node in self.nodes.items():
            kind = node.kind
            if kind == NODE_L:
                verdicts[nid] = self._l_live(nid, epoch)[0]
            elif kind == NODE_V:
                verdicts[nid] = self._v_verdict(nid, epoch)[0]
            elif kind == NODE_J:
                verdicts[nid] = self._j_verdict(nid, epoch)[0]
            elif kind == NODE_R:
                verdicts[nid] = all(verdicts[e] for e in node.edges)
            elif kind == NODE_TOP:
                verdicts[nid] = all(verdicts[e] for e in node.edges)
        self.verdicts = verdicts
        return verdicts

    def _v_verdict(self, nid: str, epoch: int) -> Tuple[bool, str]:
        """单用途证据：结构可采信许可证中，当前时刻至少 1 个存活来源。"""
        m = self.v_meta[nid]
        if m.struct_reason != "ok":
            return False, m.struct_reason
        # 结构可采信的许可证中，按当前时刻与撤回状态过滤出存活来源
        live_sources: Dict[str, List[str]] = {}
        for lid in m.eligible_license_ids:
            lnid = self.lic_to_node[lid]
            ok, _ = self._l_live(lnid, epoch)
            if not ok:
                continue
            src = self.l_meta[lnid].source_id
            live_sources.setdefault(src, []).append(lid)
        if len(live_sources) >= 1:
            return True, "live_source_ok"
        return False, "no_live_license_at_epoch"

    def _j_verdict(self, nid: str, epoch: int) -> Tuple[bool, str]:
        """联合披露判定。

        - 每个用途的单用途 V 必须成立；
        - 当两个（或更多）用途共同出现时，存活来源必须包含至少 2 个
          相互独立的 source_id，且每个用途都被这些来源覆盖。
        """
        m = self.j_meta[nid]
        for v in m.v_nodes:
            ok, reason = self._v_verdict(v, epoch)
            if not ok:
                return False, "purpose_" + self.v_meta[v].purpose + ":" + reason
        if len(m.purposes) < 2:
            return True, "single_purpose_ok"
        # 收集每个用途当前存活的独立来源
        sources_by_purpose: Dict[str, set] = {}
        for v in m.v_nodes:
            vm = self.v_meta[v]
            srcs = set()
            for lid in vm.eligible_license_ids:
                lnid = self.lic_to_node[lid]
                ok, _ = self._l_live(lnid, epoch)
                if ok:
                    srcs.add(self.l_meta[lnid].source_id)
            sources_by_purpose[vm.purpose] = srcs
        union = set().union(*sources_by_purpose.values())
        if len(union) < 2:
            return False, "need_two_independent_sources"
        # 每项用途至少被一个存活来源覆盖（上面的 V 已保证；此处显式留断言）
        if any(not s for s in sources_by_purpose.values()):
            return False, "uncovered_purpose"
        return True, "independent_sources_ok"

    def root_hash(self) -> str:
        """根哈希绑定结构、求值时刻与撤回集合；任一变化根哈希随之变化。"""
        if self.epoch is None:
            raise RuntimeError("需先调用 evaluate()")
        body = {
            "top_struct": self.nodes[self.top_id].struct_hash,
            "epoch": self.epoch,
            "revoked": sorted(self.revoked_key_ids),
            "verdicts": {nid: bool(v) for nid, v in self.verdicts.items()},
        }
        return sha256_hex(canonical(body))

    # ----- 撤回与增量重查 -------------------------------------------------

    def affected_closure(self, key_id: str) -> List[str]:
        """撤回 key_id 后受影响的节点闭包（不含 TOP，TOP 恒重绑）。

        返回按 DAG 拓扑序排列的节点 id：重查时父节点一定先于子节点。
        节点按插入顺序构建（L->V->J->R->TOP），该顺序本身就是拓扑序。
        """
        seeds = {nid for nid, m in self.l_meta.items()
                 if m.key_id == key_id}
        reverse: Dict[str, List[str]] = {nid: [] for nid in self.nodes}
        for nid, node in self.nodes.items():
            for e in node.edges:
                reverse[e].append(nid)
        affected: set = set()
        stack = list(seeds)
        while stack:
            cur = stack.pop()
            if cur in affected or cur == self.top_id:
                continue
            affected.add(cur)
            stack.extend(reverse[cur])
        return [nid for nid in self.nodes if nid in affected]

    def recheck_after_revocation(self, epoch: int, key_id: str):
        """在当前撤回集合上新增撤回一份签章，仅重查闭包内节点。

        返回 dict：revoked_key、rechecked（含 TOP 的实际重查节点 id 列表）、
        recheck_count、flipped（结论翻转的节点）、root_hash_before/after、
        invalidated_claims（新失效的披露元组假名化前的键）。
        """
        if self.epoch is None:
            self.evaluate(epoch)
        before = dict(self.verdicts)
        root_before = self.root_hash()
        closure = self.affected_closure(key_id)

        self.revoked_key_ids.add(key_id)
        flipped: List[str] = []
        # 只对闭包内节点按拓扑序重算；闭包外节点结论原样保留，结构哈希不变。
        # 闭包向上闭合：J/R 入闭包时其 V/L 祖先也必在闭包内并已先重算。
        for nid in closure:
            node = self.nodes[nid]
            old = before.get(nid)
            if node.kind == NODE_L:
                new = self._l_live(nid, epoch)[0]
            elif node.kind == NODE_V:
                new = self._v_verdict(nid, epoch)[0]
            elif node.kind == NODE_J:
                new = self._j_verdict(nid, epoch)[0]
            else:  # NODE_R：其唯一 J 祖先已在闭包内重算
                new = all(self.verdicts[e] for e in node.edges)
            self.verdicts[nid] = new
            if old != new:
                flipped.append(nid)

        # TOP 每次撤回都重新绑定 epoch/撤回集合并重算根哈希
        top = self.nodes[self.top_id]
        old_top = before.get(self.top_id)
        new_top = all(self.verdicts[e] for e in top.edges)
        self.verdicts[self.top_id] = new_top
        if old_top != new_top:
            flipped.append(self.top_id)

        rechecked = closure + [self.top_id]
        invalidated = sorted(
            self.r_meta[nid].subject_h + "|" + self.r_meta[nid].custodian
            + "|" + ",".join(self.r_meta[nid].purposes)
            for nid in flipped if self.nodes[nid].kind == NODE_R
        )
        root_after = self.root_hash()
        return {
            "revoked_key": key_id,
            "rechecked": rechecked,
            "recheck_count": len(rechecked),
            "closure_count_excluding_top": len(closure),
            "flipped": sorted(flipped),
            "flipped_count": len(set(flipped)),
            "invalidated_claims": invalidated,
            "root_hash_before": root_before,
            "root_hash_after": root_after,
            "untouched_node_count": len(self.nodes) - len(set(rechecked)),
        }

    # ----- 报告与证明束 ---------------------------------------------------

    def baseline_tuples(self) -> set:
        """原始许可证直接授予的披露元组 (主体, 保管组, 用途) 集合。"""
        out = set()
        for m in self.l_meta.values():
            if not m.sig_valid:
                continue
            for p in m.purposes:
                out.add((m.subject, m.custodian, p))
        return out

    def _covered_by_single_license(self, subject_h: str, custodian: str,
                                   purposes: Tuple[str, ...]) -> bool:
        """结构判定：该用途组合是否已由一份许可证完整覆盖。

        只要求同组同主体、签章合法且用途包含该组合；不考虑时限与撤回——
        “压缩是否新增披露”是结构事实，而“当前是否获准”由节点结论在给定
        epoch/撤回集合下另行回答，两个维度正交。
        """
        need = set(purposes)
        for m in self.l_meta.values():
            if (m.sig_valid and m.subject_h == subject_h
                    and m.custodian == custodian
                    and need.issubset(set(m.purposes))):
                return True
        return False

    def verdict_report(self, salt: str = "") -> List[dict]:
        """每个披露元组一行的结论报告（主体已假名化）。"""
        rows = []
        for claim in self.claims:
            purposes = tuple(sorted(claim["purposes"]))
            r_id = self.r_index[(claim["subject"], claim["custodian"], purposes)]
            rmeta = self.r_meta[r_id]
            j_id = self.nodes[r_id].edges[0]
            v_ids = self.nodes[j_id].edges
            reasons = {}
            for v in v_ids:
                vm = self.v_meta[v]
                _, reason = self._v_verdict(v, self.epoch)
                reasons[vm.purpose] = reason
            j_ok, j_reason = self._j_verdict(j_id, self.epoch)
            added = not self._covered_by_single_license(
                rmeta.subject_h, claim["custodian"], purposes)
            row = {
                "pseudonym": pseudonym(claim["subject"], salt),
                "subject_hash": rmeta.subject_h,
                "custodian": claim["custodian"],
                "purposes": list(purposes),
                "approved": bool(self.verdicts[r_id]),
                "added_by_compression": added,
                "reasons": reasons,
                "joint_reason": j_reason,
                "r_node": r_id,
                "key_dependency": rmeta.key_dependency,
            }
            rows.append(row)
        return rows

    def unapproved_new_tuples(self, salt: str = "") -> List[dict]:
        """精确答案：压缩新增、且当前未获准的披露元组。"""
        return [r for r in self.verdict_report(salt)
                if r["added_by_compression"] and not r["approved"]]

    def proof_bundle(self, salt: str = "",
                     input_digests: Optional[Dict[str, str]] = None) -> dict:
        """生成不含原始主体的可独立重算证明束。"""
        node_records = []
        for nid, node in self.nodes.items():
            rec = {
                "id": nid,
                "kind": node.kind,
                "struct_hash": node.struct_hash,
                "edges": list(node.edges),
                "verdict": bool(self.verdicts.get(nid)),
                "inputs": self._public_inputs(nid, salt),
            }
            node_records.append(rec)
        rows = self.verdict_report(salt)
        return {
            "schema": "audit-license-proof/1",
            "pseudo_salt_id": sha256_hex(salt)[:12],
            "epoch": self.epoch,
            "revoked_key_ids": sorted(self.revoked_key_ids),
            "keystore_key_ids": self.keystore.key_ids(),
            "input_digests": input_digests or {},
            "root_hash": self.root_hash(),
            "node_count": len(node_records),
            "nodes": node_records,
            "disclosures": rows,
            "unapproved_new": [
                {k: row[k] for k in ("pseudonym", "subject_hash", "custodian",
                                     "purposes", "reasons", "r_node")}
                for row in rows if row["added_by_compression"]
                and not row["approved"]
            ],
        }

    def _public_inputs(self, nid: str, salt: str) -> dict:
        node = self.nodes[nid]
        kind = node.kind
        if kind == NODE_L:
            m = self.l_meta[nid]
            return {
                "license_id": m.lic_id,
                "subject_hash": m.subject_h,
                "custodian": m.custodian,
                "source_id": m.source_id,
                "key_id": m.key_id,
                "purposes": list(m.purposes),
                "nbf": m.nbf,
                "exp": m.exp,
                "sig_valid": m.sig_valid,
            }
        if kind == NODE_V:
            m = self.v_meta[nid]
            _, reason = self._v_verdict(nid, self.epoch)
            return {
                "pseudonym": pseudonym(m.subject, salt),
                "subject_hash": m.subject_h,
                "custodian": m.custodian,
                "purpose": m.purpose,
                "matched_licenses": m.matched_license_ids,
                "eligible_licenses": m.eligible_license_ids,
                "struct_reason": m.struct_reason,
                "epoch_reason": reason,
            }
        if kind == NODE_R:
            m = self.r_meta[nid]
            return {
                "pseudonym": pseudonym(m.subject, salt),
                "subject_hash": m.subject_h,
                "custodian": m.custodian,
                "purposes": list(m.purposes),
                "key_dependency": m.key_dependency,
            }
        # J / TOP：结构输入本身不含主体原文，直接公开
        return dict(node.inputs)


# ---------------------------------------------------------------------------
# 独立重算复核
# ---------------------------------------------------------------------------

def verify_bundle(bundle: dict, licenses: List[dict], claims: List[dict],
                  keystore: Keystore) -> dict:
    """由原始输入与密钥库完全独立地重建 DAG，逐项比对证明束。

    不读取束内任何结论作为信任根；只复用其结构哈希与输入做对照。
    返回 {"ok": bool, "checks": [...], "mismatches": [...]}。
    """
    licenses, claims, _ = parse_inputs(licenses, claims)
    dag = AuditDAG(licenses, claims, keystore)
    dag.evaluate(bundle["epoch"], bundle.get("revoked_key_ids", ()))

    checks: List[str] = []
    mismatches: List[str] = []

    def expect(cond: bool, name: str, detail: str = "") -> None:
        checks.append(name + (":" + detail if detail else ""))
        if not cond:
            mismatches.append(name + (":" + detail if detail else ""))

    expect(dag.root_hash() == bundle["root_hash"], "root_hash")
    expect(len(dag.nodes) == bundle["node_count"], "node_count")
    bundle_nodes = {n["id"]: n for n in bundle["nodes"]}
    expect(set(bundle_nodes) == set(dag.nodes), "node_id_set")

    for nid, node in dag.nodes.items():
        bn = bundle_nodes.get(nid)
        if bn is None:
            continue
        expect(bn["struct_hash"] == node.struct_hash, "struct_hash", nid)
        expect(sorted(bn["edges"]) == sorted(node.edges), "edges", nid)
        expect(bool(bn["verdict"]) == bool(dag.verdicts[nid]),
               "verdict", nid)
        # 重算每个节点的内容寻址哈希
        recomputed = sha256_hex(
            canonical({"kind": node.kind, "inputs": node.inputs}))
        expect(recomputed == node.struct_hash, "content_addressing", nid)

    # 全部许可证签章独立重验：结论必须与 DAG 的采信结果一致（允许存在
    # 故意损坏/密钥缺失的许可证，它们应被稳定判定为不可采信）
    for lic in licenses:
        nid = dag.lic_to_node[lic["id"]]
        expect(keystore.verify_license(lic) == dag.l_meta[nid].sig_valid,
               "license_signature", lic["id"])

    # 披露结论与“未获准新增”集合独立复算
    fresh_rows = dag.verdict_report()
    bundle_rows = {(r["subject_hash"], r["custodian"], tuple(r["purposes"])): r
                   for r in bundle["disclosures"]}
    for row in fresh_rows:
        key = (row["subject_hash"], row["custodian"], tuple(row["purposes"]))
        br = bundle_rows.get(key)
        expect(br is not None, "disclosure_present", str(key))
        if br is not None:
            expect(br["approved"] == row["approved"], "approval", str(key))
            expect(br["added_by_compression"] == row["added_by_compression"],
                   "compression_delta", str(key))

    fresh_bad = {(r["subject_hash"], r["custodian"], tuple(r["purposes"]))
                 for r in dag.unapproved_new_tuples()}
    bundle_bad = {(r["subject_hash"], r["custodian"], tuple(r["purposes"]))
                  for r in bundle["unapproved_new"]}
    expect(fresh_bad == bundle_bad, "unapproved_new_set")

    # 泄露检查：束的 JSON 文本中不得出现任何原始主体
    raw_text = canonical(bundle)
    for lic in licenses:
        expect(lic["subject"] not in raw_text, "no_raw_subject",
               lic["subject"][:2] + "***")
    for c in claims:
        expect(c["subject"] not in raw_text, "no_raw_subject",
               c["subject"][:2] + "***")

    return {"ok": not mismatches, "checks": checks,
            "mismatches": mismatches,
            "recomputed_root_hash": dag.root_hash()}


def digest_inputs(licenses: List[dict], claims: List[dict]) -> Dict[str, str]:
    return {
        "licenses_sha256": sha256_hex(canonical(licenses)),
        "claims_sha256": sha256_hex(canonical(claims)),
    }

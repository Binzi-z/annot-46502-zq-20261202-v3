# -*- coding: utf-8 -*-
"""验证器单元测试（仅标准库，python -m unittest 可直接运行）。"""

from __future__ import annotations

import ast
import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import auditvalidator as av
from auditvalidator import (
    AuditDAG, Keystore, ValidationError, canonical, digest_inputs,
    hmac_hex, license_canonical, parse_inputs, pseudonym, sha256_hex,
    verify_bundle,
)
import make_inputs

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(ROOT, "data")

EPOCH = make_inputs.EPOCH


def make_keystore():
    keys = {}
    for kid in ("k1", "k2", "k3", "k4"):
        keys[kid] = sha256_hex(("test-" + kid).encode())
    return Keystore(keys), keys


def sign(lic, keys):
    lic = dict(lic)
    lic["sig"] = hmac_hex(bytes.fromhex(keys[lic["key_id"]]),
                          license_canonical(lic))
    return lic


def lic(id_, subject, custodian, source, key_id, purposes, keys,
        nbf=EPOCH - 100, exp=EPOCH + 100):
    raw = dict(id=id_, subject=subject, custodian=custodian,
               source_id=source, key_id=key_id, purposes=purposes,
               nbf=nbf, exp=exp)
    return sign(raw, keys)


def claim(subject, custodian, purposes):
    return dict(subject=subject, custodian=custodian,
                purposes=list(purposes))


def build(licenses, claims, keystore, revoked=(), epoch=EPOCH):
    l, c, _ = parse_inputs(licenses, claims)
    dag = AuditDAG(l, c, keystore)
    dag.evaluate(epoch, revoked)
    return dag


class CanonicalAndCryptoTests(unittest.TestCase):
    def test_canonical_is_stable_and_order_independent(self):
        a = canonical({"b": 1, "a": [1, 2, {"z": 0}]})
        b = canonical({"a": [1, 2, {"z": 0}], "b": 1})
        self.assertEqual(a, b)
        self.assertNotIn(" ", a)

    def test_bad_signature_rejected_constant_time(self):
        ks, keys = make_keystore()
        good = lic("L1", "s1", "g1", "src1", "k1", ["marketing"], keys)
        self.assertTrue(ks.verify_license(good))
        bad = dict(good, sig="0" * 64)
        self.assertFalse(ks.verify_license(bad))
        # 密钥库里不存在的 key_id
        missing = dict(good, key_id="nope")
        self.assertFalse(ks.verify_license(missing))

    def test_tampered_payload_fails_signature(self):
        ks, keys = make_keystore()
        good = lic("L1", "s1", "g1", "src1", "k1", ["marketing"], keys)
        tampered = dict(good, exp=EPOCH + 999)
        self.assertFalse(ks.verify_license(tampered))


class IndependenceRuleTests(unittest.TestCase):
    def setUp(self):
        self.ks, self.keys = make_keystore()

    def test_two_independent_sources_approves_joint(self):
        lics = [
            lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys),
            lic("L2", "s1", "g1", "srcB", "k2", ["analytics"], self.keys),
        ]
        dag = build(lics, [claim("s1", "g1", ("marketing", "analytics"))],
                    self.ks)
        rows = dag.verdict_report()
        self.assertTrue(rows[0]["approved"])
        self.assertTrue(rows[0]["added_by_compression"])
        self.assertEqual(rows[0]["joint_reason"], "independent_sources_ok")

    def test_same_source_twice_fails_independence(self):
        lics = [
            lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys),
            lic("L2", "s1", "g1", "srcA", "k2", ["analytics"], self.keys),
        ]
        dag = build(lics, [claim("s1", "g1", ("marketing", "analytics"))],
                    self.ks)
        rows = dag.verdict_report()
        self.assertFalse(rows[0]["approved"])
        self.assertEqual(rows[0]["joint_reason"],
                         "need_two_independent_sources")

    def test_single_purpose_needs_only_one_source(self):
        lics = [lic("L1", "s1", "g1", "srcA", "k1", ["marketing"],
                    self.keys)]
        dag = build(lics, [claim("s1", "g1", ("marketing",))], self.ks)
        rows = dag.verdict_report()
        self.assertTrue(rows[0]["approved"])

    def test_custodian_boundary_blocks_merge(self):
        lics = [
            lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys),
            lic("L2", "s1", "g2", "srcB", "k2", ["analytics"], self.keys),
        ]
        dag = build(lics, [claim("s1", "g1", ("marketing", "analytics"))],
                    self.ks)
        rows = dag.verdict_report()
        self.assertFalse(rows[0]["approved"])
        self.assertIn("custodian_group_boundary",
                      rows[0]["joint_reason"])

    def test_time_window_enforced(self):
        lics = [
            lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys,
                nbf=0, exp=EPOCH + 1000),
            lic("L2", "s1", "g1", "srcB", "k2", ["analytics"], self.keys,
                nbf=EPOCH - 500, exp=EPOCH - 200),  # 在 EPOCH 已过期
        ]
        c = [claim("s1", "g1", ("marketing", "analytics"))]
        dag = build(lics, c, self.ks)
        self.assertFalse(dag.verdict_report()[0]["approved"])
        # 求值时刻提前到两份许可证共同有效的窗口内 -> 获准
        early = build(lics, c, self.ks, epoch=EPOCH - 400)
        self.assertTrue(early.verdict_report()[0]["approved"])
        # 再提前到 L2 生效之前 -> 仍不获准
        too_early = build(lics, c, self.ks, epoch=EPOCH - 600)
        self.assertFalse(too_early.verdict_report()[0]["approved"])

    def test_bad_signature_license_never_trusted(self):
        good = lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys)
        bad = lic("L2", "s1", "g1", "srcB", "k2", ["analytics"], self.keys)
        bad["sig"] = "f" * 64
        dag = build([good, bad],
                    [claim("s1", "g1", ("marketing", "analytics"))], self.ks)
        self.assertFalse(dag.verdict_report()[0]["approved"])

    def test_single_license_covering_both_is_not_compression_delta(self):
        # 单证覆盖双用途：不算压缩新增，但单一来源不满足“两用途共同出现
        # 需两项独立来源”，故联合披露仍判未获准
        lics = [lic("L1", "s1", "g1", "srcA", "k1",
                    ["marketing", "analytics"], self.keys)]
        dag = build(lics, [claim("s1", "g1", ("marketing", "analytics"))],
                    self.ks)
        row = dag.verdict_report()[0]
        self.assertFalse(row["approved"])
        self.assertEqual(row["joint_reason"],
                         "need_two_independent_sources")
        self.assertFalse(row["added_by_compression"])
        # 非压缩新增 -> 不出现在“未获准新增”答案里
        self.assertEqual(dag.unapproved_new_tuples(), [])


class DAGSharingTests(unittest.TestCase):
    def setUp(self):
        self.ks, self.keys = make_keystore()

    def test_identical_intermediate_is_one_node(self):
        lics = [
            lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys),
            lic("L2", "s1", "g1", "srcB", "k2", ["analytics"], self.keys),
        ]
        claims = [claim("s1", "g1", ("marketing", "analytics")),
                  claim("s1", "g1", ("marketing", "analytics"))]  # 重复去重
        dag = build(lics, claims, self.ks)
        # 重复声明被 parse_inputs 去掉，R 节点只有一个
        r_nodes = [n for n in dag.nodes.values() if n.kind == av.NODE_R]
        self.assertEqual(len(r_nodes), 1)
        # 同一 (主体,保管组,用途) 的 V 节点在不同联合间精确共享：
        # 再建一个含 marketing 单用途的声明，应复用同一个 V
        l, c, _ = parse_inputs(
            lics, claims + [claim("s1", "g1", ("marketing",))])
        dag2 = AuditDAG(l, c, self.ks)
        dag2.evaluate(EPOCH)
        v_marketing = [n for n in dag2.nodes.values()
                       if n.kind == av.NODE_V
                       and dag2.v_meta[n.nid].purpose == "marketing"]
        self.assertEqual(len(v_marketing), 1)

    def test_struct_hash_invariant_under_revocation(self):
        lics = [
            lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys),
            lic("L2", "s1", "g1", "srcB", "k2", ["analytics"], self.keys),
        ]
        dag = build(lics, [claim("s1", "g1", ("marketing", "analytics"))],
                    self.ks)
        before = {nid: n.struct_hash for nid, n in dag.nodes.items()}
        dag.recheck_after_revocation(EPOCH, "k1")
        after = {nid: n.struct_hash for nid, n in dag.nodes.items()}
        self.assertEqual(before, after)  # 撤回只改结论，不改结构哈希

    def test_root_hash_binds_epoch_and_revocation(self):
        lics = [
            lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys),
            lic("L2", "s1", "g1", "srcB", "k2", ["analytics"], self.keys),
        ]
        c = [claim("s1", "g1", ("marketing", "analytics"))]
        d1 = build(lics, c, self.ks)
        d2 = build(lics, c, self.ks, revoked=("k1",))
        d3 = build(lics, c, self.ks, epoch=EPOCH + 50)
        self.assertNotEqual(d1.root_hash(), d2.root_hash())
        self.assertNotEqual(d1.root_hash(), d3.root_hash())
        # 同输入同状态重算 -> 根哈希一致
        d4 = build(copy.deepcopy(lics), copy.deepcopy(c), self.ks)
        self.assertEqual(d1.root_hash(), d4.root_hash())


class RevocationTests(unittest.TestCase):
    def setUp(self):
        self.ks, self.keys = make_keystore()
        self.licenses = [
            lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], self.keys),
            lic("L2", "s1", "g1", "srcB", "k2", ["analytics"], self.keys),
            # s2 为单用途披露：一个存活来源即获准，便于验证撤回隔离
            lic("L3", "s2", "g1", "srcC", "k3", ["marketing"], self.keys),
        ]
        self.claims = [
            claim("s1", "g1", ("marketing", "analytics")),
            claim("s2", "g1", ("marketing",)),
        ]

    def test_revocation_only_invalidates_dependent_proofs(self):
        dag = build(self.licenses, self.claims, self.ks)
        r_s1 = dag.r_index[("s1", "g1",
                            ("analytics", "marketing"))]
        r_s2 = dag.r_index[("s2", "g1", ("marketing",))]
        self.assertTrue(dag.verdicts[r_s1])
        self.assertTrue(dag.verdicts[r_s2])
        rev = dag.recheck_after_revocation(EPOCH, "k1")
        self.assertFalse(dag.verdicts[r_s1])  # 依赖 k1 -> 失效
        self.assertTrue(dag.verdicts[r_s2])   # 不依赖 k1 -> 仍然成立
        flipped_r = [n for n in rev["flipped"]
                     if dag.nodes[n].kind == av.NODE_R]
        self.assertEqual(flipped_r, [r_s1])

    def test_incremental_matches_full_recompute(self):
        dag = build(copy.deepcopy(self.licenses),
                    copy.deepcopy(self.claims), self.ks)
        rev = dag.recheck_after_revocation(EPOCH, "k2")
        full = AuditDAG(copy.deepcopy(self.licenses),
                        copy.deepcopy(self.claims), self.ks)
        full.evaluate(EPOCH, ("k2",))
        self.assertEqual(dag.verdicts, full.verdicts)
        self.assertEqual(dag.root_hash(), full.root_hash())
        # 重查数严格小于全量节点数
        self.assertLess(rev["recheck_count"], len(dag.nodes))

    def test_untouched_verdicts_unchanged(self):
        dag = build(self.licenses, self.claims, self.ks)
        before = dict(dag.verdicts)
        rev = dag.recheck_after_revocation(EPOCH, "k1")
        touched = set(rev["rechecked"])
        for nid, verdict in before.items():
            if nid not in touched:
                self.assertEqual(dag.verdicts[nid], verdict)

    def test_revoke_unused_key_touches_nothing_but_top(self):
        dag = build(self.licenses, self.claims, self.ks)
        rev = dag.recheck_after_revocation(EPOCH, "k4")
        self.assertEqual(rev["closure_count_excluding_top"], 0)
        self.assertEqual(rev["recheck_count"], 1)  # 仅 TOP 重绑


class PrivacyAndBundleTests(unittest.TestCase):
    def test_bundle_has_no_raw_subject_and_recomputes(self):
        ks, keys = make_keystore()
        lics = [
            lic("L1", "secret-subject", "g1", "srcA", "k1",
                ["marketing"], keys),
            lic("L2", "secret-subject", "g1", "srcB", "k2",
                ["analytics"], keys),
        ]
        c = [claim("secret-subject", "g1", ("marketing", "analytics"))]
        dag = build(lics, c, ks)
        bundle = dag.proof_bundle("salt-xyz", digest_inputs(lics, c))
        text = canonical(bundle)
        self.assertNotIn("secret-subject", text)
        # 假名稳定且不等于原主体
        self.assertEqual(bundle["disclosures"][0]["pseudonym"],
                         pseudonym("secret-subject", "salt-xyz"))
        result = verify_bundle(bundle, lics, c, ks)
        self.assertTrue(result["ok"], result["mismatches"])
        self.assertEqual(result["recomputed_root_hash"],
                         bundle["root_hash"])

    def test_bundle_detects_tampered_verdict(self):
        ks, keys = make_keystore()
        lics = [lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], keys)]
        c = [claim("s1", "g1", ("marketing",))]
        dag = build(lics, c, ks)
        bundle = dag.proof_bundle()
        bundle["nodes"][0]["verdict"] = not bundle["nodes"][0]["verdict"]
        result = verify_bundle(bundle, lics, c, ks)
        self.assertFalse(result["ok"])
        self.assertTrue(any("verdict" in m for m in result["mismatches"]))

    def test_different_salts_yield_different_pseudonyms(self):
        p1 = pseudonym("s1", "salt-a")
        p2 = pseudonym("s1", "salt-b")
        self.assertNotEqual(p1, p2)


class InputValidationTests(unittest.TestCase):
    def test_missing_field_raises(self):
        with self.assertRaises(ValidationError):
            parse_inputs([{"id": "L1"}], [])

    def test_duplicate_claims_deduped(self):
        ks, _ = make_keystore()
        c = [claim("s1", "g1", ("marketing",)),
             claim("s1", "g1", ("marketing",))]
        _, unique, dup = parse_inputs([], c)
        self.assertEqual(dup, 1)
        self.assertEqual(len(unique), 1)

    def test_duplicate_license_id_raises(self):
        ks, keys = make_keystore()
        l1 = lic("L1", "s1", "g1", "srcA", "k1", ["marketing"], keys)
        l2 = lic("L1", "s2", "g1", "srcB", "k2", ["analytics"], keys)
        with self.assertRaises(ValidationError):
            parse_inputs([l1, l2], [])


class GeneratedFixtureTests(unittest.TestCase):
    """对 make_inputs 生成的小/大输入做端到端断言。"""

    @classmethod
    def setUpClass(cls):
        # 若 data/ 尚未生成，则现场确定性生成
        if not os.path.exists(os.path.join(DATA, "keystore.json")):
            make_inputs.main()
        cls.ks = Keystore.load(os.path.join(DATA, "keystore.json"))
        with open(os.path.join(DATA, "small_input.json"),
                  encoding="utf-8") as fh:
            cls.small = json.load(fh)
        with open(os.path.join(DATA, "large_input.json"),
                  encoding="utf-8") as fh:
            cls.large = json.load(fh)

    def test_small_exact_unapproved_set(self):
        p = self.small
        dag = build(p["licenses"], p["claims"], self.ks)
        salt = p["pseudo_salt"]
        got = {(r["pseudonym"], r["custodian"], tuple(r["purposes"]))
               for r in dag.unapproved_new_tuples(salt)}
        want = {(pseudonym(s, salt), g, tuple(sorted(ps)))
                for s, g, ps in p["expected_unapproved_new"]}
        self.assertEqual(got, want)
        # 获准的新增联合
        approved_new = {(r["pseudonym"], tuple(r["purposes"]))
                        for r in dag.verdict_report(salt)
                        if r["added_by_compression"] and r["approved"]}
        want_a = {(pseudonym(s, salt), tuple(sorted(ps)))
                  for s, g, ps in p["expected_approved_new"]}
        self.assertEqual(approved_new, want_a)

    def test_small_bundle_recomputes_and_no_leak(self):
        p = self.small
        dag = build(p["licenses"], p["claims"], self.ks)
        bundle = dag.proof_bundle(p["pseudo_salt"],
                                  digest_inputs(p["licenses"], p["claims"]))
        result = verify_bundle(bundle, p["licenses"], p["claims"], self.ks)
        self.assertTrue(result["ok"], result["mismatches"])
        raw = canonical(bundle)
        for lic in p["licenses"]:
            self.assertNotIn(lic["subject"], raw)

    def test_large_revocation_light_vs_heavy(self):
        p = self.large
        comp = p["revocation_comparison"]
        counts = {}
        for label in ("light", "heavy"):
            dag = build(copy.deepcopy(p["licenses"]),
                        copy.deepcopy(p["claims"]), self.ks)
            rev = dag.recheck_after_revocation(p["epoch"], comp[label])
            # 与全量重算逐节点对照
            full = AuditDAG(copy.deepcopy(p["licenses"]),
                            copy.deepcopy(p["claims"]), self.ks)
            full.evaluate(p["epoch"], (comp[label],))
            self.assertEqual(dag.verdicts, full.verdicts)
            self.assertEqual(dag.root_hash(), full.root_hash())
            counts[label] = rev["recheck_count"]
        self.assertLess(counts["light"], counts["heavy"])
        # 闭包外节点零重查
        dag = build(p["licenses"], p["claims"], self.ks)
        total = len(dag.nodes)
        rev = dag.recheck_after_revocation(p["epoch"], comp["heavy"])
        self.assertEqual(rev["recheck_count"] + rev["untouched_node_count"],
                         total)

    def test_large_deterministic_node_inventory(self):
        p = self.large
        dag = build(p["licenses"], p["claims"], self.ks)
        kinds = {}
        for n in dag.nodes.values():
            kinds[n.kind] = kinds.get(n.kind, 0) + 1
        self.assertEqual(kinds[av.NODE_L], len(p["licenses"]))
        self.assertEqual(kinds[av.NODE_R], len(p["claims"]))
        self.assertEqual(kinds[av.NODE_TOP], 1)


class StdlibOnlyTests(unittest.TestCase):
    """AST 扫描：实现代码不得 import 任何第三方包。"""

    def test_no_third_party_imports(self):
        roots = ("auditvalidator.py", "make_inputs.py", "run_demo.py")
        allowed_stdlib = {
            "__future__", "hashlib", "hmac", "json", "collections",
            "dataclasses", "typing", "os", "sys", "copy", "ast", "unittest",
            # 仓库内本地模块（非第三方依赖）
            "auditvalidator", "make_inputs",
        }
        for name in roots:
            with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    mods = [node.module.split(".")[0]] if node.module else []
                else:
                    continue
                for mod in mods:
                    self.assertIn(mod, allowed_stdlib,
                                  "%s imports non-stdlib %s" % (name, mod))


if __name__ == "__main__":
    unittest.main(verbosity=2)

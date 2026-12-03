# -*- coding: utf-8 -*-
"""离线验证器演示入口（仅标准库）。

流程：
  1. 载入离线密钥库与确定性合成输入；
  2. 构建内容寻址证明 DAG 并在固定 epoch 求值；
  3. 精确输出压缩新增的所有未获准披露元组（主体已假名化）；
  4. 写出可独立重算的证明束并执行独立复核，校验无原始主体泄露；
  5. 小数据：撤回一份签章，验证仅依赖它的证明失效；
  6. 大输入：更换撤回对象（light vs heavy），报告实际重查节点数，
     并对照全量重算证明增量结果一致。

控制台只输出 ASCII；完整中文报告写入 artifacts/report.txt（UTF-8）。
"""

from __future__ import annotations

import copy
import json
import os
import sys

from auditvalidator import (
    AuditDAG, Keystore, canonical, digest_inputs, parse_inputs,
    pseudonym, verify_bundle,
)

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")
ART_DIR = os.path.join(HERE, "artifacts")


def load_json(name: str):
    with open(os.path.join(DATA_DIR, name), "r", encoding="utf-8") as fh:
        return json.load(fh)


def fresh_dag(payload: dict, keystore: Keystore) -> AuditDAG:
    licenses, claims, _dup = parse_inputs(
        payload["licenses"], payload["claims"])
    dag = AuditDAG(licenses, claims, keystore)
    dag.evaluate(payload["epoch"])
    return dag


def full_recheck_equivalence(dag: AuditDAG, epoch: int, key_id: str) -> dict:
    """用全新 DAG 做全量求值，对照增量撤回后的结论与根哈希。"""
    full = AuditDAG(copy.deepcopy(dag.licenses), copy.deepcopy(dag.claims),
                    dag.keystore)
    full.evaluate(epoch, list(dag.revoked_key_ids))
    same_verdicts = all(full.verdicts[k] == dag.verdicts[k]
                        for k in full.verdicts)
    return {
        "same_verdicts": same_verdicts,
        "full_root_hash": full.root_hash(),
        "incremental_root_hash": dag.root_hash(),
        "root_match": full.root_hash() == dag.root_hash(),
        "full_node_count": len(full.nodes),
    }


def run_small(keystore: Keystore, lines: list) -> dict:
    payload = load_json("small_input.json")
    dag = fresh_dag(payload, keystore)
    salt = payload["pseudo_salt"]
    bundle = dag.proof_bundle(salt, digest_inputs(payload["licenses"],
                                                  payload["claims"]))
    verify = verify_bundle(bundle, payload["licenses"],
                           payload["claims"], keystore)

    lines.append("=" * 72)
    lines.append("一、小数据独立核对（epoch=%d）" % payload["epoch"])
    lines.append("=" * 72)
    lines.append("DAG 节点总数：%d（L/V/J/R/TOP 内容寻址，同内容即共享）"
                 % len(dag.nodes))
    lines.append("根哈希：%s" % dag.root_hash())
    lines.append("")
    lines.append("【精确答案】压缩新增且当前未获准的披露元组（共 %d 项）："
                 % len(bundle["unapproved_new"]))
    for row in bundle["unapproved_new"]:
        lines.append("  - 假名 %s | 保管组 %s | 用途 %s | 逐用途原因 %s"
                     % (row["pseudonym"], row["custodian"],
                        "/".join(row["purposes"]),
                        canonical(row["reasons"])))
    lines.append("")
    lines.append("全部声明行（含获准/非新增对照）：")
    for row in bundle["disclosures"]:
        tag = "新增" if row["added_by_compression"] else "既有"
        verdict = "获准" if row["approved"] else "未获准"
        lines.append("  %s | %s | %s | %s | %s"
                     % (row["pseudonym"], tag, verdict,
                        "/".join(row["purposes"]), row["joint_reason"]))

    # 与生成器内置的手算基线逐行比对
    expected = {(pseudonym(s, salt), g, tuple(sorted(ps)))
                for s, g, ps in payload["expected_unapproved_new"]}
    actual = {(r["pseudonym"], r["custodian"], tuple(r["purposes"]))
              for r in bundle["unapproved_new"]}
    baseline_match = expected == actual
    lines.append("")
    lines.append("手算基线一致性：%s（期望 %d 项，实得 %d 项）"
                 % ("通过" if baseline_match else "失败",
                    len(expected), len(actual)))
    lines.append("独立重算复核：%s（%d 项检查，%d 项不符）"
                 % ("通过" if verify["ok"] else "失败",
                    len(verify["checks"]), len(verify["mismatches"])))
    lines.append("重算根哈希：%s" % verify["recomputed_root_hash"])

    # 撤回一份签章：key-light-000 只支撑 alpha 的 marketing
    lines.append("")
    lines.append("【撤回实验】撤回 key-light-000（仅 alpha 的 marketing 依赖它）")
    rev = dag.recheck_after_revocation(payload["epoch"], "key-light-000")
    lines.append("实际重查节点数：%d（闭包 %d + 根节点 1）；未触及节点 %d"
                 % (rev["recheck_count"],
                    rev["closure_count_excluding_top"],
                    rev["untouched_node_count"]))
    lines.append("结论翻转节点：%s" % ", ".join(rev["flipped"]))
    lines.append("受波及而失效的披露：%s"
                 % (canonical(rev["invalidated_claims"]) or "无"))
    equiv = full_recheck_equivalence(dag, payload["epoch"], "key-light-000")
    lines.append("增量重查 vs 全量重算：结论一致=%s，根哈希一致=%s"
                 % (equiv["same_verdicts"], equiv["root_match"]))

    # 对照：撤回一把 delta 不依赖的密钥（key-light-006 支撑 delta，
    # 但 delta 的联合本就由 L07 单证覆盖）——再演示一次“只伤依赖方”
    dag2 = fresh_dag(payload, keystore)
    rev2 = dag2.recheck_after_revocation(payload["epoch"], "key-light-006")
    lines.append("对照撤回 key-light-006：重查 %d 节点，翻转 %s，失效披露 %s"
                 % (rev2["recheck_count"],
                    canonical(rev2["flipped"]) or "无",
                    canonical(rev2["invalidated_claims"]) or "无"))

    # 泄露自检：证明束文本中不得出现任何原始主体
    raw = canonical(bundle)
    leaked = sorted({c["subject"] for c in payload["claims"]
                     if c["subject"] in raw})
    lines.append("原始主体泄露检查：%s（命中 %d 个）"
                 % ("通过" if not leaked else "失败", len(leaked)))

    with open(os.path.join(ART_DIR, "small_proof_bundle.json"), "w",
              encoding="utf-8") as fh:
        json.dump(bundle, fh, ensure_ascii=False, indent=2, sort_keys=True)
    return {"baseline_match": baseline_match, "verify_ok": verify["ok"],
            "leak_count": len(leaked),
            "root_match": equiv["root_match"],
            "recheck": rev, "recheck_alt": rev2}


def run_large(keystore: Keystore, lines: list) -> dict:
    payload = load_json("large_input.json")
    dag = fresh_dag(payload, keystore)
    salt = payload["pseudo_salt"]
    bundle = dag.proof_bundle(salt, digest_inputs(payload["licenses"],
                                                  payload["claims"]))
    verify = verify_bundle(bundle, payload["licenses"],
                           payload["claims"], keystore)

    lines.append("")
    lines.append("=" * 72)
    lines.append("二、结构化大输入（epoch=%d）" % payload["epoch"])
    lines.append("=" * 72)
    lines.append("许可证 %d 份，声明 %d 条，DAG 节点 %d 个"
                 % (len(payload["licenses"]), len(payload["claims"]),
                    len(dag.nodes)))
    kind_count = {}
    for n in dag.nodes.values():
        kind_count[n.kind] = kind_count.get(n.kind, 0) + 1
    lines.append("节点分类：" + canonical(kind_count))
    lines.append("根哈希：%s" % dag.root_hash())

    bad = bundle["unapproved_new"]
    lines.append("")
    lines.append("压缩新增且未获准的披露元组：共 %d 项（样例前 10 项）"
                 % len(bad))
    for row in bad[:10]:
        lines.append("  - %s | %s | %s | %s"
                     % (row["pseudonym"], row["custodian"],
                        "/".join(row["purposes"]),
                        canonical(row["reasons"])))
    reason_hist: dict = {}
    for row in bundle["disclosures"]:
        reason_hist[row["joint_reason"]] = reason_hist.get(
            row["joint_reason"], 0) + 1
    lines.append("联合判定原因分布：" + canonical(reason_hist))
    lines.append("独立重算复核：%s（%d 项检查，%d 项不符）"
                 % ("通过" if verify["ok"] else "失败",
                    len(verify["checks"]), len(verify["mismatches"])))

    # 更换撤回对象：light（局部）vs heavy（横向共享）
    comp = payload["revocation_comparison"]
    results = {}
    lines.append("")
    lines.append("【更换一项撤回后的实际重查节点数】")
    for label, kid in (("light 局部密钥", comp["light"]),
                       ("heavy 共享密钥", comp["heavy"])):
        d = fresh_dag(payload, keystore)
        rev = d.recheck_after_revocation(payload["epoch"], kid)
        equiv = full_recheck_equivalence(d, payload["epoch"], kid)
        results[label] = {"key_id": kid, **rev,
                          "equivalence": equiv}
        lines.append(
            "  %s（%s）：重查 %d 节点（闭包 %d + 根 1），翻转 %d，"
            "未触及 %d，全量对照一致=%s"
            % (label, kid, rev["recheck_count"],
               rev["closure_count_excluding_top"], rev["flipped_count"],
               rev["untouched_node_count"], equiv["root_match"]))
    light_n = results["light 局部密钥"]["recheck_count"]
    heavy_n = results["heavy 共享密钥"]["recheck_count"]
    lines.append("结论：heavy 撤回的重查规模是 light 的 %.1f 倍——"
                 "精确共享放大了撤回闭包，但闭包外节点零重查。"
                 % (heavy_n / light_n))

    with open(os.path.join(ART_DIR, "large_proof_bundle.json"), "w",
              encoding="utf-8") as fh:
        json.dump(bundle, fh, ensure_ascii=False, indent=2, sort_keys=True)
    return {"verify_ok": verify["ok"], "results": results,
            "node_count": len(dag.nodes), "bad_count": len(bad)}


def main() -> int:
    os.makedirs(ART_DIR, exist_ok=True)
    keystore = Keystore.load(os.path.join(DATA_DIR, "keystore.json"))
    lines = ["跨代审计许可证离线验证器 — 运行报告",
             "密钥库 key_id 数：%d" % len(keystore.key_ids()), ""]
    small = run_small(keystore, lines)
    large = run_large(keystore, lines)
    report = "\n".join(lines) + "\n"
    report_path = os.path.join(ART_DIR, "report.txt")
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(report)

    # 控制台 ASCII 摘要（避免 Windows 控制台代码页问题）
    print("report written to", report_path)
    print("small: baseline_match=%s verify=%s leak=%s root_match=%s"
          % (small["baseline_match"], small["verify_ok"],
             small["leak_count"], small["root_match"]))
    print("small recheck count (key-light-000):",
          small["recheck"]["recheck_count"])
    print("large: verify=%s bad_tuples=%d nodes=%d"
          % (large["verify_ok"], large["bad_count"], large["node_count"]))
    for label, r in large["results"].items():
        print("large revocation [%s %s] recheck=%d flipped=%d"
              % (label, r["key_id"], r["recheck_count"], r["flipped_count"]))
    ok = (small["baseline_match"] and small["verify_ok"]
          and small["leak_count"] == 0 and small["root_match"]
          and large["verify_ok"]
          and all(r["equivalence"]["root_match"]
                  for r in large["results"].values()))
    print("OVERALL:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

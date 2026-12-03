# 跨代审计许可证的无损归并 — 离线验证器

纯 Windows Python 3 标准库实现（`hashlib` / `hmac` / `json` / `dataclasses` /
`collections` / `unittest`，无第三方依赖）。题面原文见 `task/PROMPT.txt`，
仓库内材料均为本地合成输入。

## 题面规则到实现的映射

| 题面要求 | 实现 |
| --- | --- |
| 每批附带允许披露用途、签章来源和时限的许可证 | `auditvalidator.License` 字段：`purposes` / `source_id` / `key_id` / `nbf` / `exp`，签章为对规范 JSON 的 HMAC-SHA256 |
| 许可证只能在同一保管组内合并 | `_eligible_licenses` 以 `(主体哈希, 保管组, 用途)` 过滤；跨组来源计入 `matched` 但不进入 `eligible`，给出 `custodian_group_boundary` |
| 两个用途共同出现时必须保有两项相互独立的来源证据 | 单用途 V 节点只要求 ≥1 个存活来源；联合节点 `_j_verdict` 在用途数 ≥2 时要求存活 `source_id` 并集 ≥2，且每个用途都有覆盖 |
| 时限 | `_l_live` 按求值时刻判定 `nbf <= epoch < exp`，区分 `not_before` / `expired` |
| 精确求出压缩新增的所有未获准披露元组 | 结构谓词 `_covered_by_single_license` 判定“是否压缩新增”，与当前获准状态正交；`unapproved_new_tuples()` 给出精确集合 |
| 不暴露原始主体的可独立重算证明 | 证明束只含 `PSU-` 假名（带盐 HMAC）与 SHA-256 主体哈希；`verify_bundle` 从原始输入完全重建 DAG 逐项复核，并做原始主体字符串泄露扫描 |
| 合并允许精确共享中间节点 | 内容寻址 DAG：节点 id 与 `struct_hash` 仅由 `{kind, inputs}` 决定，相同 `(主体,保管组,用途)` 的 V 节点在多条声明间只存一份 |
| 撤回一份签章只使依赖它的证明失效 | `affected_closure` 沿反向边求闭包，`recheck_after_revocation` 只按拓扑序重查闭包 + 根节点；结构哈希不随撤回变化，并与全新全量重算逐节点对照 |

节点分层：`L`（许可证叶子）→ `V`（单用途证据）→ `J`（联合独立性）→
`R`（披露元组结果）→ `TOP`（绑定 epoch 与撤回集合的根）。

## 文件

- `auditvalidator.py` — 核心库：签章校验、输入校验、内容寻址 DAG、求值、
  撤回增量重查、假名化、证明束与独立复核。
- `make_inputs.py` — 确定性合成输入（无随机源，密钥由 SHA-256 派生，
  重复运行逐字节一致）。
- `run_demo.py` — 端到端演示，报告写入 `artifacts/report.txt`。
- `tests/test_validator.py` — 29 项 unittest。
- `data/` — 密钥库、小数据（11 证 / 8 声明，可手算）、结构化大输入
  （352 证 / 104 声明 / 737 DAG 节点；每组含健壮主体与 4 类脆弱主体，
  注入过期、坏签、跨组、单来源、无支撑五类缺陷）。
- `artifacts/` — 运行产物：报告与两份证明束 JSON。

## 运行

```powershell
python -X utf8 make_inputs.py     # 生成 data/（已提交可直接用）
python -X utf8 run_demo.py        # 端到端演示 + 自校验
python -X utf8 -m unittest discover -s tests -v
```

## 关键结果（固定 epoch=1000000）

小数据精确答案为 5 项压缩新增且未获准的披露：

- bravo：两用途只有同一来源 → `need_two_independent_sources`
- charlie：第二来源落在另一保管组 → `custodian_group_boundary`
- echo：第二来源已过期 → `no_live_license_at_epoch`
- foxtrot：无任何许可证 → `no_license_covers_purpose`
- golf：唯一许可证签章损坏 → `bad_or_missing_signature`

对照：alpha 的两用途联合由两个独立来源支撑，属“新增且获准”；delta 的联合
由单份许可证直接覆盖，不计入压缩新增。

撤回实验（大输入，737 个 DAG 节点）：

| 撤回对象 | 实际重查节点 | 翻转 | 未触及 | 与全量重算 |
| --- | --- | --- | --- | --- |
| light 局部密钥 `key-light-000` | 5（闭包 4 + 根 1） | 1 | 732 | 结论/根哈希完全一致 |
| heavy 共享密钥 `key-heavy-00` | 63（闭包 62 + 根 1） | 18 | 674 | 结论/根哈希完全一致 |

heavy 的重查规模是 light 的 12.6 倍：精确共享放大了撤回闭包，
但闭包外节点零重查；每次增量结果都用全新 DAG 全量求值对照验证。

大输入 40 项未获准披露的原因分布（每类 8 项，对应一组一个脆弱主体）：

| 原因 | 触发缺陷 |
| --- | --- |
| `no_live_license_at_epoch` | 该用途唯一来源已过 `exp` |
| `bad_or_missing_signature` | 该用途唯一来源签章损坏 |
| `custodian_group_boundary` | 来源落在相邻保管组，不能并入本组 |
| `need_two_independent_sources` | 两用途存活但只来自同一 `source_id` |
| `no_license_covers_purpose` | ghost 主体无任何许可证 |

# 账号检索分页的可见性一致性

题面见 `task/PROMPT.txt`。仓库附本地合成输入及其格式检查。本实现只用 Windows
Python 3.12 标准库，离线模拟敏感成员目录查询，验证“两台只在隐藏面上不同的目录，
对相同公开输入必须给出完全一致的公开行为”。

## 运行

```powershell
python -m unittest discover -s tests          # 23 项单元测试 + 原 fixture 测试
python -m memb_dir.run_demo all               # 小目录 + 六万条完整实验
python -m memb_dir.run_demo small             # 仅对抗小目录（含穷举/场景/缺陷证据）
python -m memb_dir.run_demo large             # 仅六万条多机构实验
python -m memb_dir.run_demo replay evidence/small/flaw_F6.json   # 重放证据
```

## 模块

| 模块 | 职责 |
| --- | --- |
| `memb_dir/errors.py` | 9 类稳定错误分类（`E_*`），两台服务器共用同一分类口径 |
| `memb_dir/model.py` | 成员/读者/请求/响应、确定性 `canonical_json`、参数校验 |
| `memb_dir/synthetic.py` | 两种合成目录、A/B 单隐藏人变异、隐藏差异不变量校验 |
| `memb_dir/storage.py` | 角色索引存储，实测 `rows_read` / `index_probes` / 扫描字节 |
| `memb_dir/server.py` | 硬化服务器（HMAC 游标、视图版本、幂等 refresh）与 7 类缺陷变体 |
| `memb_dir/transport.py` | 可控读取屏障：前置丢请求、后置丢回执，按调用序号精确触发 |
| `memb_dir/client.py` | 三个可重放场景 S1/S2/S3 |
| `memb_dir/checker.py` | 独立检查器：参考游标、配对查询计划、最早差异定位、证据落盘 |
| `memb_dir/explorer.py` | 小模型穷举：页长 × 并列键 × 过滤 × 翻页 × 重试 |
| `memb_dir/run_demo.py` | 命令行编排、六万条实验、证据回放 |

## 关键语义

* **游标绑定**：载荷含 `reader_id` + `view_version` + 排序键 + 过滤条件，
  HMAC-SHA256 签名；换身份报 `E_CURSOR_IDENTITY`，视图发布后旧游标报
  `E_CURSOR_VIEW_STALE`，篡改报 `E_CURSOR_MALFORMED`。
* **并列键**：所有排序以 `(sort_key, member_id)` 收尾成全序，过滤在物化视图
  上执行，撤回行夹在命中区间内也不会越过撤回边界。
* **屏障**：前置屏障无服务器副作用；后置屏障已提交、重试走 nonce 幂等表，
  硬化实现的同源回执逐字段相同。

### 三个场景

* **S1 长期固定上一页**：目录两次发布后复用旧游标，稳定返回
  `E_CURSOR_VIEW_STALE`，新游标对照正常。
* **S2 新角色预先签出但已被撤销**：前置屏障拦掉撤回后首次请求，重试送达后
  稳定返回 `E_ROLE_REVOKED`。
* **S3 刷新成功却丢回执**：后置屏障吞掉首条回执，同 nonce 重试原样返回。

### 七类可注入缺陷（全部被检查器定位并可回放）

| 缺陷 | 泄漏方式 | 最早差异字段 | 通道 |
| --- | --- | --- | --- |
| F1 | total_count 按全量候选计数 | `total_count` | query |
| F2 | offset/物理窗口分页，撤回槽位挤位致提前终止、尾页丢行 | `rows_read` / 游标与行交付 | query |
| F3 | 过滤放回撤回行 | `total_count` | query |
| F4 | 忽略游标视图版本 | `error` | stale_cursor |
| F5 | 每次查询全表实读 | `rows_read` | query |
| F6 | 角色撤回误分类为游标损坏 | `error` | refresh |
| F7 | refresh 重试旋转回执游标 | `receipt_cursor` | refresh |

## 实测结论（见 `reports/run_report.json`）

* 对抗小目录：144 组查询计划 + refresh/陈旧游标矩阵 + 重试网格，硬化 A/B
  对四种隐藏变异全部等价；F1–F7 全部捕获，证据跨运行逐字节确定。
* 六万条多机构（5 机构、8 角色）：目标读者可见 26,504 行；只变一名隐藏人，
  88 次配对查询的结果、总数、游标有无、错误分类、四项访问计量**零差异**；
  存储字节差异精确为 +189（新增）/ +2（换部门）/ −3（换标签）/ −2（撤回）。
* 所有证据为 canonical JSON，`replay` 子命令可独立复现最早差异。25 个证据
  文件跨运行逐字节一致（`reports/run_report.json` 另含 `elapsed_seconds`
  墙钟计时，因此该汇总文件本身不参与确定性比较）。

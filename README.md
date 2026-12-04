# LessonPack — 三个乡村教学点的离线教案包分发

一个**纯标准库**可运行的协议实现与模拟器：首次印发编号、两个公开授权章节、
合成答案的分片封存、交卷屏障后的阈值恢复、异步名单调整，以及课堂状态查询。

```
/workspace
├── lessonpack/
│   ├── canonical.py      # 签名/摘要用的确定性 JSON
│   ├── model.py          # Ed25519 签名、X25519 收件密钥、原子落盘、包身份
│   ├── crypto/           # AES-256-GCM / Ed25519 / X25519 / HKDF / Shamir（含 KAT 自检）
│   ├── issuance.py       # 只追加的首次印发编号账本
│   ├── roster.py         # 名单版本链、改名、替换、持久交卷保护
│   ├── submission.py     # 持久交卷日志 + “全班交齐”屏障事件
│   ├── vault.py          # 封卷、2-of-3 分片、开封令牌、答案恢复
│   ├── site.py           # 教学点本地盘、网络记录器、答案节点、主校
│   ├── release.py        # 开封编排与本地答案缓存
│   ├── distribution.py   # 端到端封装（PackageSpec / prepare / collect_and_open）
│   ├── mailbox.py        # 断连可累积的本地消息箱（每端独立持久目录）
│   ├── review_common.py  # 盲阅消息域、教师可见字段白名单
│   ├── review_source.py  # 来源点：送阅、领取归档分
│   ├── review_office.py  # 教务：批次、指派、容量、转派、正式评分
│   ├── review_teacher.py # 外站教师：本地留痕登记、断连续传
│   ├── review_session.py # 三端编排（可用独立进程替换）
│   ├── review_cli.py     # 阅卷流程可复跑入口
│   └── cli.py            # 演示入口
└── tests/                # 76 个 unittest 用例（support.py 提供三站点夹具）
```

## 运行

```bash
# 演示：三个互相隔离的教学点，各自封卷、各自收卷、各自开封
python3 -m lessonpack.cli demo                 # 临时目录
python3 -m lessonpack.cli demo --workdir /tmp/demo

# 盲阅：来源点送阅、教务按批指派、外站教师评分、来源点领回分数
python3 -m lessonpack.review_cli demo --workdir /tmp/grading --fresh
python3 -m lessonpack.review_cli demo --workdir /tmp/grading   # 重启后复跑
python3 -m lessonpack.review_cli status --workdir /tmp/grading
# 也可以从主 CLI 进入
python3 -m lessonpack.cli grade-demo --workdir /tmp/grading --fresh

# 测试（从 /workspace 运行）
python3 -m unittest discover -s tests -t tests
```

无第三方依赖；密码学原语在 `lessonpack/crypto/` 内实现，模块导入时跑
FIPS-197 / RFC 8032 / RFC 7748 / NIST SP 800-38D 已知答案自检。
若部署环境有 `cryptography` 一类常用库，可只在 `crypto/` 内替换实现，
其余模块只依赖 `aead_encrypt/aead_decrypt`、`ed25519_*`、`x25519*`、
`hkdf_sha256`、`shamir_*` 这些接口。

## 协议要点

### 1. 首次印发编号（只追加）
`IssuanceLedger` 为每个封卷包分配一次从 1 开始、步长 1 的编号。
记录 `(site_id, number, package_id, identity, prev_hash, entry_hash)` 逐条
Ed25519 签名并哈希链接；中途删条或改号在重启装载时立刻报错。
同一包重复发布走幂等路径，不消耗新编号；同一考试身份换包号会被拒绝。

### 2. 公开可授权章节 + 合成答案
`TeachingSite.publish()` 产出 `packages/<package_id>.public.json`，包含：
两个公开章节、签名的封卷清单、站点发布证明、首次印发编号。
公开包在断网时可直接 `read_public_offline()`；其中**没有答案明文**，
只有 `answer_envelope`（AEAD 密文）和 `answer_commitment`。
清单同时承诺 `exam_commitment = H(package_id, 两章, 答案)`，题目/答案/
身份三者绑定，调包或换答案都会失配。

### 3. 封卷早于收卷
随机答案密钥加密答案；答案密钥再由随机 32 字节 share secret 包裹；
share secret 以 **k-of-n（默认 2-of-3）** 拆分到与主校隔离的答案节点。
封卷不依赖任何交卷，公开材料先发出去也拿不到答案：单节点的盘 + 完整对话
只有 1 个分片，低于门限，且分片标签只能由重建后的 secret 验证。

### 4. 交卷屏障（all-collected）
`SubmissionJournal` 先 `fsync` 追加、再进内存；报告只有
`count / commitments / receipt_root`，不含学号姓名（无法知道谁没交）。
`build_collected_event()` 仅在以下条件全部成立时签发事件：
名单已封存、每个**在册**学生对该包都有持久交卷、不存在未知学号、班级非空。
事件绑定 `manifest_digest + roster_hash + receipt_root + count`，不能挪用到
别的包、别的名单或更旧的名单版本。

### 5. 开封令牌与阈值取片
主校（exam authority）校验事件与名单快照后才签 `open-token`。
每个节点独立复核令牌、清单、事件和快照，然后把**自己的**分片重新包裹到
请求站点的 X25519 公钥（上下文绑定 package/token nonce/x），密文才上网。
站点收到 ≥k 份后本地解包、重建成答案密钥、解出答案并校验承诺。
线上永远没有明文分片或答案；`Network.send` 还会拒绝任何名为
`answer/share/secret/...` 的明文字段。丢一个节点时 2-of-3 仍可恢复。

### 6. 异步名单调整
`Roster` 维护 `site_pub / main_pub` 两条链上的版本：版本号连续、
`prev_hash` 链接、Ed25519 验签。主校在教学点“未决”阶段可：
* **改名** —— 同一 `student_ref`，旧名进 `aliases`，交卷计数不变；
* **替换** —— 旧 ref 置 `active=False`，新 ref 记 `replaces`；
* 已持久交卷的 ref 进 `protected_refs`，任何版本都不得删除/停用，
  也不能被“替换”顶掉。
名单与交卷日志都落盘，重启后 `TeachingSite.restore()` 重建并恢复保护关系。

### 7. 课堂状态查询
`TeachingSite.query_status(package_id)` 返回三态（不含答案内容）：
* `sealed_not_opened`（已封未取，`sealed_not_opened=True`）
* `recovered`（已复原）
* `can_refetch=True`（本地答案缓存仍可取，`reread_answer()` 断网可用）

### 8. 封卷后的外站盲阅
来源点在**已交齐**（`all-collected-event` 可签发）的印发包上，逐生把
`student_ref`、卷面字节与持久交卷记录里的 `paper_commitment` 送给教务。
教务重新哈希并核对这次送阅与该生持久交卷完全一致，且只接受
`synthetic`（已脱敏）的合成卷面；随后**不再保存学号姓名**，只留盲阅代号。
同一份卷面字节若来自不同交卷记录（同包不同生、或不同包），各自得到
独立代号、独立阅卷、独立归档，互不合并。

* 教务按批设定一个整数满分与每位外站教师的负责卷数上限；逐卷指派。
* 发给教师的信封只含**盲阅代号、卷面字节、满分**；
  `review_common.check_teacher_privacy` 会拒绝任何含原站、学号、原交卷
  记录或答案的字段，教师端也没有可读出这些信息的入口。
* 教师端登记评分**以本端持久落盘为准**：fsync 完成后即成功，回传可晚到。
  区间为 `[0, 满分]` 的整数；同一 `msg_id` 重送为幂等，不重复记分。
* 每份卷只采用一份正式评分；后续评分请求不能改写已归档结果。
* 容量 = 未完成指派（含为替补预留的占位）+ 已正式评分的卷；退出且未
  评分的任务释放名额。所有操作按签名后的 `msg_id` 幂等，重送不重复占容量。

**转派**：旧教师失联时，教务可换人，并为替补预留一个名额；旧指派在
停止确认前仍接受本端登记。若旧教师在停止前已持久登记（以教师端记录的
`seq` 为准），回传到达即采用旧分并释放替补名额，替补不再开始。只有
旧指派停止**已确认**且无正式评分时，替补才真正拿到卷面并开始。停止后
迟到的评分请求一律拒绝。消息迟到、重复或乱序时，教务按**持久事实**而
非到达顺序办结。

教务可查每份卷仍是 `pending_review` / `transfer_pending` / `archived`。
来源点用自己的 `package_id + student_ref` 领取归档分；回执绑定同一盲阅
代号与 `paper_commitment`，不会串到别的学生。来源点、教务、评阅端各用
独立持久目录，`Mailbox` 负责断连排队与乱序/重复投递；进程重启后从各自
日志续跑未结工作。

### 9. 同名课程防串包
包身份 = `site_id + 课程名 + 课程代码 + 学期 + exam_uuid`，
`package_id = LP-<H(identity)>`。清单、分片信封、开封令牌全部校验
`identity` 与 `package_id`；别站的同名“数学”包无法解开本站材料。

## 测试覆盖（76 例）

| 文件 | 覆盖 |
|---|---|
| `test_issuance_and_license.py` | 两章+答案封印、断网阅读、编号单调/幂等/防删改 |
| `test_barrier.py` | 未交齐拒开、计数报告无身份、事件签名与绑定、持久交卷、重启 |
| `test_shares.py` | Shamir 任意 k 组合、k-1 不足、篡改拒绝、单节点不可复原、掉盘恢复 |
| `test_roster.py` | 改名保计数、替换待交者、已交者保护、版本链防伪、封存冻结 |
| `test_binding_and_status.py` | 同名课程串包拒绝、分片包绑定、三站点隔离、状态机、线上无明文 |
| `test_restart.py` | 名单/编号/公开包/答案缓存重启存活、损坏日志拒绝 |
| `test_adversarial.py` | 伪造事件、教师自签、令牌挪用、旧名单重放、篡改分片 |
| `test_grading.py` | 送阅核对、教师不见身份、容量/替补、唯一正式分、转派与乱序去重、重启续跑、相同卷面分别阅档 |

## 安全边界说明

* 这是离线分发协议实现，不是生产密码学库。AES 的 S-box 查表对缓存计时
  侧信道不做防护，`crypto/` 内的实现仅用于本仓库的离线工具与测试；
  生产部署应替换为常用密码库的同名原语。
* 站点持有 `site_key` 与本地答案缓存密钥；本模型假定站点主机本身不被
  完全攻陷。节点、主校与站点三方的密钥互不共享，答案是“节点门限 +
  站点解密”才可得的。
* `Network` 是模拟通道，其价值在于记录并断言“没有可解密材料/答案上线”，
  而非提供真实传输保密性。

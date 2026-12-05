# LessonPack — 三个乡村教学点的离线教案包分发

一个**纯标准库**可运行的协议实现与模拟器：首次印发编号、两个公开授权章节、
合成答案的分片封存、交卷屏障后的阈值恢复、异步名单调整、课堂状态查询，
以及教学点共享实验器材的借用、跨点调拨与主校离线对账。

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
│   ├── makeup_common.py  # 补考消息域、角色、生命周期常量、半开区间
│   ├── makeup_office.py  # 教务：轮次、时钟、报名核验、排场/补排引擎、凭证、签到
│   ├── makeup_source.py  # 来源点：代办报名、课程代码与正式成绩核验、凭证留档
│   ├── makeup_centre.py  # 考点：凭证核验、场次期间实际到场登记（断连先落盘）
│   ├── makeup_session.py # 补考三端编排（独立持久目录 + 邮箱）
│   ├── makeup_cli.py     # 补考复跑入口与本地 HTTP 服务
│   ├── equipment_common.py  # 器材消息域、确定性单号、交接链校验
│   ├── equipment_site.py    # 教学点：在库/借出/在途、借还、出库与到货入库
│   ├── equipment_office.py  # 主校：唯一编号登记、迟到/乱序记录对账
│   ├── equipment_session.py # 器材三端编排（独立持久目录 + 邮箱）
│   ├── equipment_cli.py  # 器材复跑入口与本地 HTTP 服务
│   └── cli.py            # 演示入口
└── tests/                # 142 个 unittest 用例（support.py / makeup_support.py /
                          #   equipment_support.py 提供三站点夹具）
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

# 补考排场：建轮次、报名核验、正式发布、签到、停场补排、重启恢复
python3 -m lessonpack.makeup_cli demo --workdir /tmp/makeup --fresh
python3 -m lessonpack.makeup_cli demo --workdir /tmp/makeup     # 重启复跑
python3 -m lessonpack.makeup_cli status --workdir /tmp/makeup
python3 -m lessonpack.makeup_cli serve --workdir /tmp/makeup --port 8120
# 也可以从主 CLI 进入
python3 -m lessonpack.cli makeup-demo --workdir /tmp/makeup --fresh

# 器材借用与跨点调拨：借还、出库、到货入库、离线收发、迟到/乱序对账、重启
python3 -m lessonpack.equipment_cli demo --workdir /tmp/equipment --fresh
python3 -m lessonpack.equipment_cli demo --workdir /tmp/equipment   # 重启复跑
python3 -m lessonpack.equipment_cli status --workdir /tmp/equipment
python3 -m lessonpack.equipment_cli serve --workdir /tmp/equipment --port 8130
# 也可以从主 CLI 进入
python3 -m lessonpack.cli equipment-demo --workdir /tmp/equipment --fresh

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

### 10. 补考排场（一轮内多科目一次排齐）
补考轮在既有的首次印发与盲阅归档成绩之上运行，三方各自独立持久目录：

* **建轮**：教务设定科目（课程代码对应原印发包）与各科及格分，逐场登记
  科目、教学点、半开区间 `[start,end)` 起止分钟和座位数，并维护只向前
  推进的本轮时钟（不能回拨、不能原地不动）。
* **报名**：由来源教学点代办，给出本站学生标识、每个科目对应的本站原
  印发包、可到教学点与可用时段。教务用来源点**已核验并归档的正式成绩**
  判定哪些科目低于及格分须补考；任一科缺正式成绩、包的课程代码与科目
  不符、或没有待考科目都不受理；同一教学点同一学生本轮只能报一次。
  场次必须落在所报教学点与时段内，时间按半开区间判定且不得重叠。
* **正式发布（只此一次）**：在所有场次开始前发布一次，发布即结束报名。
  每位获安排的考生必须**排齐全部待考科目，否则一席也不占**。算法先
  最大化获安排人数，人数相同时保留较早受理的报名；入选名单相同时，按
  报名先后逐人、按科目编号逐科比较，优先开始更早的场次，同开始时间按
  场次编号。学生可查各科场次与**逐科独立的签到凭证**，未排上者也能
  查到结果与缺失科目。
* **签到**：考点凭与本人、本考点、本场相符的凭证，仅在场次进行期间
  （`start ≤ 时钟 < end`）登记实际到场；每席只能签到一次。凭证被篡改、
  用于别的考点或场次都拒绝。考点先在本盘 fsync 落盘再回传，断连时
  消息在 `Mailbox` 排队，重连后凭同一请求编号幂等送达。
* **停场补排（每次原子生效）**：正式发布后可停用一个尚未开场的场次，
  同时为该科登记一个尚未开场的替换场次。原场次凭证作废，本轮同一场次
  编号不得再用；其余科目的座位、凭证与已签到记录原样保留。把本次失去
  座位者与此番之前仍待安置者一起，用尚未开场的空位按**同样的排序与
  最多安排人数规则**补排；补排只涉及缺失科目且必须与保留场次同时排得
  下，补不齐不占新位置。**首次发布就未排上的报名不参加**停场补排。
* **请求编号与一致性**：所有写操作带 `request_id`，同一编号重送返回
  当时记录的结果，同一编号改内容拒绝；正式发布、停场补排、签到都在
  教务的单锁内一次生效，并发办理时座位与签到结果一致。所有事实进
  只追加签名日志，重启后可按考生和场次查询当前安排、待安置情况与
  实际签到。原有的印发、盲阅与成绩领取流程不受影响、照常使用。

### 11. 器材借用与跨点调拨（主校离线时仍可办理）

同一批实验器材由几个乡村教学点轮流使用，主校只做登记与事后对账；每个
教学点各有独立持久目录（`equipment-site.jsonl`），主校有
`equipment-office.jsonl`，彼此只经 `Mailbox` 交换签名文档。

* **唯一编号与初始保管点**：主校 `MainEquipmentOffice.register_item()` 为
  每件器材签发一次 `equipment-registration`（编号、初始保管点、标签），
  任何站点都不能重复登记同一编号或把它改成另一保管点。
* **借给本站学生**：只有**当前保管点**能对在库器材办理借用；借用按本站
  在册学生的稳定 `student_ref` 登记（不存姓名），所以主校改名不会丢失
  未结借用。借出期间既不能再借也不能调拨。归还在**出借点**凭原借用
  文档办结，别点或重复归还都拒绝。
* **出库与调拨单**：发出点在确认器材实际离库后生成 `equipment-transfer`
  文档，绑定器材编号、发出点、指定接收点、`handover_no` 与
  `prev_ticket`（上一位保管者的单号）。文档签发后该器材即在途，任何站点
  都不能借出，发出点也不能再次调拨。
* **到货入库**：指定接收点先核对调拨单（编号、单据号、接收点、交接链），
  再显式确认**实物到货**（`verify_physical=True`）才把器材纳入本站库存；
  入库后即可借出或继续调拨，包括调回曾经的保管点。调拨单不能用于别的
  器材或接收点；同一单据重复送达只返回原收货记录，不再入库。
* **离线交接链**：每个点都会保存收到的历次交接文档。接收点在**主校离线**
  时即可凭随器材同来的前置交接文档，把整条链从主校登记一路验到本次
  调拨单（`verify_lineage`），无须等主校逐跳登记；教学点之间可直接交换
  签名调拨单（`note_transfer_document`）。
* **迟到/重复/乱序对账**：主校把各点记录（借出、归还、出库、收货）
  收进只追加收件箱（按确定单据号去重），再按**可接续的事实**逐条核对：
  登记 → 紧接的调拨单（且上一跳已凭收货确认到货）→ 该保管期的借出按
  `borrow_seq` 顺序 → 对应归还。能接续的才记入已核对状态；接不上的
  显示为**待核对**并给出最后已核对的位置/单据/状态。记录补齐后自动
  收敛到实际保管点与在库、借出或在途状态；旧记录不能把器材退回过去
  的状态（交接序号只增、已完结借用不会重开）。
* **同一编号幂等**：借出、归还、出库、收货都以请求编号落盘；重送返回
  原办理结果，同一编号改内容拒绝。单点写锁保证同一件在库器材并发借出/
  调拨只有一个生效；重启后可从各自日志补发已办结记录与调拨单，已交出
  的保管权不会恢复。

本地入口：`python3 -m lessonpack.equipment_cli serve --workdir ... --port 8130`
（`GET /overview /pending /borrows /item/<no> /site/<id>/<no>`，
`POST /register /lend /return /return-borrow /dispatch /receive /resend /link`）。

## 测试覆盖（142 例）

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
| `test_makeup_arrangement.py` | 挂科判定、四类报名拒绝、请求编号幂等/改内容拒绝、全有或全无、最多人数与受理序、开始时间/场次号决胜、半开区间不重叠、发布一次性 |
| `test_makeup_lifecycle.py` | 时钟单向、窗口内签到、一席一签、凭证绑定/作废、停场补排与保留席位、编号不复用、首发布未排上者不补排、断连排队、并发一致、重启恢复 |
| `test_equipment_lending.py` | 唯一编号/初始保管点、仅保管点借给本站生、在途不得借、归还只在出借点、改名不丢借用、调拨单绑定器材/收发点、无实物确认不入库、旧单不二次入库、调回原保管点、并发借出/调拨唯一生效 |
| `test_equipment_reconciliation.py` | 离线收货与借出、点拨间直传单、迟到/重复/乱序收敛、不可接续记录显示待核对与最后已核对位置、旧记录不回退、请求编号幂等/改内容拒绝、重启补发与保管权不可恢复 |

## 安全边界说明

* 这是离线分发协议实现，不是生产密码学库。AES 的 S-box 查表对缓存计时
  侧信道不做防护，`crypto/` 内的实现仅用于本仓库的离线工具与测试；
  生产部署应替换为常用密码库的同名原语。
* 站点持有 `site_key` 与本地答案缓存密钥；本模型假定站点主机本身不被
  完全攻陷。节点、主校与站点三方的密钥互不共享，答案是“节点门限 +
  站点解密”才可得的。
* `Network` 是模拟通道，其价值在于记录并断言“没有可解密材料/答案上线”，
  而非提供真实传输保密性。

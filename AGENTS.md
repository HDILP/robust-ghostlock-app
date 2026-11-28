# AGENTS.md

GhostLock：Android 内核提权工具。通过 PI-futex 竞争覆盖 waiter，依次完成
W1（SELinux）、W2（凭据/uid 0）、W3（seccomp），最后 handoff 给 root child 做
KernelSU 模块加载。内核按精确 `uname -r` 匹配 HOCON profile，未匹配即拒绝运行。

## 三层架构

| 层        | 位置                | 说明                                                                                       |
| --------- | ------------------- | ------------------------------------------------------------------------------------------ |
| Android   | `app/`              | Kotlin/Compose UI、HOCON profile 解析/合并/覆盖、Shizuku UserService、日志                 |
| Native    | `src/core/`         | C++23 攻击 runtime，产物 `build/native/ghostlock`                                          |
| Extractor | `tools/extract_rs/` | Rust；boot.img / OTA / URL → `--format conf`（flatten GLK profile）/ `--format json`（v1） |

- Native 不是 JNI：`libghostlock.so` 是可执行 ELF，由 Kotlin `ProcessBuilder` 启动。
  CLI：`--ghostlock-app-call`（stdin GLK1）/ `--load-prebuilt-profile <bin>`
  （无参数的 v1 `offsets.json` 入口已移除）。入口细节见
  `docs/analysis/native-entrypoint-plan.md`（git 历史）。
- 内置 profile 在 `app/src/main/assets/kernel_profiles/`：`index.conf` 索引、
  `<uname-r>.conf` 每 release 一份、`execution-*.conf` 公共/分 route 调参、
  `credential-6x.conf`、`kernelsnitch-6x.conf`。格式为 HOCON（支持 `include`）。
- 组件模型：frontend（`root_child`；`umh_forward` 占位不可用）× backend（`cve_2026_43499`；
  `cve_2026_64560` 占位不可用）× middleware（`select_stack` / `tcp_zerocopy` / `multicast_waiter`），
  由 `Pipeline<F,B,M>` 编译期固定。组合与可用性的唯一权威是 `route/component_catalog.hpp`，
  选择显式来自 profile/wire，不从 kernel 版本推断。

## 常用命令

```sh
# Native
make -C src ghostlock                 # NDK 构建（ANDROID_NDK_HOME 或 local.properties）
make -C src native-host-tests         # 主机单元测试（含固定向量/生命周期）
make -C src lint-tidy                 # clang-tidy，要求 0 findings
ANDROID_NDK_HOME=... make -C src      # NDK 未自动探测时的显式写法

# Android / 提取器
./gradlew :app:assembleDebug
./gradlew :app:testDebugUnitTest
./gradlew exportKernelProfiles        # 生成 GLK1 .bin 到 build/kernel-profiles/
(cd tools/extract_rs && cargo test --release)

# 攻击函数形状对比（攻击路径改动必须跑）
python3 tools/cmp_disasm.py <baseline-binary> build/native/ghostlock
```

## 改动流程：先设计，后改动（强制）

先读 `docs/development/design-philosophy.md`（设计思想：11 条原则，以 SWEBOK/ISO 12207/ISO 25010
等软件工程理论为依据，含理论锚点与项目实例）。
完整工程规范见 `docs/development/engineering-standards.md`（架构/数据流/控制流/数据结构/代码风格/
文档/验证的详细规则 + 外部标准来源）。**任何改动前必须先完成设计**：

1. **Explore**：先读代码与文档；用 `git log --all -- <path>` 查历史设计与 device-gate 证据
   （`docs/analysis/**` 全在 git 历史里）。
2. **Design**：S 级（注释/格式）直接改；M 级写清动机/影响文件/行为差异/验证计划；**L 级**
   （攻击关键路径、wire/profile 格式、跨 Native↔Kotlin 契约、公共数据结构、新增 route）
   必须先产出计划文档（模板见 `docs/development/documentation-standards.md`）并获用户认可，再写代码。
3. **Implement**：最小改动，只碰设计列出的文件；不动 `kernelsnitch/`、`LegacyProfileConverter.kt` 的 v1 转换与
   规范中的"明确保留"清单。
4. **Verify**：按级别跑满 §1.3 门槛并保留证据；汇报时给出命令与结果，不写"应该没问题"。

- 攻击路径改动 = `cmp_disasm`（8 函数）+ 真机门禁 + 门禁记录（格式见
  `docs/development/documentation-standards.md`），缺一不可。
- 大改动按批次推进，一个批次只做一类事，上一批验证通过再进下一批。

## 代码约定

- C++23、`-fno-rtti`、静态 libc++；`-Wall -Wextra -Wconversion -Wsign-conversion`，
  新代码不得引入告警。include 用相对 `src/core` 的路径（如 `#include "route/tcp_zerocopy_route.h"`）。
- 命名空间分层：`ghostlock::{route,session,memory,attack,race,support,profile}`；
  `kernelsnitch/` 是上游原样移植代码，不要顺手重写。
- 全局状态只允许 `g_exploit_session`（进程唯一 singleton）与启动期只读的
  `g_direct_map_end`；新代码不得再引入可变全局或引用别名。审计记录见
  `docs/analysis/native-global-state.md`（git 历史）。
- 组件结构 = identity（kind，声明型，必须 host 可编译）+ 执行 policy（frontend/backend 步骤或
  middleware route）。middleware policy 以编译期能力 + 静态 hook 表达，backend 步骤模板化在
  middleware 上直接调用（不用虚基类）；Route 类满足 `prepare → execute → disarm → destroy`，
  仅经 `status` 汇报。新增组件（middleware/backend/frontend）的完整触点清单见
  `docs/development/adding-a-component.md`。
- 双侧一致性（改了必须两边同步，测试会抓）：
  - Native `profile/model.h` 的 `RouteKind`/`kRouteCatalog` ↔ Kotlin `data/route/RouteKind.kt`
    （`route_catalog_test.cpp` / `RouteCatalogAgreementTest.kt` 断言同一列表）
  - `profile/binary.cpp` 字段表 ↔ Kotlin route config 的 `entries()/apply()/from()`，键名逐字一致
  - route 私有参数放 route 扩展节；只有共享代码会读的才进公共槽（顺序也必须一致）
- 配置权威是 GLK1 profile + HOCON。执行层不得读配置类环境变量，只允许进程/路径类
  （`GHOSTLOCK_HOME`、`TMPDIR`、`GHOSTLOCK_KSU_LOG`）。需要新状态就扩展 profile。
- **不要随意新增或叠加配置/profile 传输格式版本号**。本分支统一为 **v2**（对象分段：
  `header + sections[name → fields[name → u64]]`，presence 由键是否出现表达，值按位严格保存）。
  Kotlin 与 native 版本绑定，同一分支内直接替换，不做旧版本兼容；不同 branch 需要不同格式时，
  先改本节与 `docs/development/`，不要就地再起 v3/v4。
- v1（旧 `offsets.json`）**只在 Kotlin 侧**由 `LegacyProfileConverter.kt` 转换为 v2；
  native **不再解析 v1**（`src/core/legacy/` 的 JSON 路径已删除）。新 route/新字段不要改 v1 转换。

## 核心攻击代码审查（仅触及时执行）

以下审查只在改动触及核心攻击代码或其资源准备/回收路径时执行；普通 UI、文档、配置编辑器等未触及这些代码的改动不要求进行这组耗时检查。核心攻击代码包括 waiter/race/payload/route/exec 阶段代码，以及直接准备、持有、访问或回收其资源的代码。

- **所有权与生命周期追踪**：审查中按 Rust 式所有权思路列出每个关键对象、指针和资源的创建/获取起点、所有者、借用/访问者、访问区间、终结点及释放者。确认所有可能访问它的使用者都先于终结点停止访问；区分 owning、borrowed、shared 和 transferred ownership，并核对转移后旧所有者不再释放或访问。
- **UAF 检查**：逐条检查普通对象与资源路径，确认不存在 use-after-free；只有作为漏洞原语而被有意利用的目标对象生命周期例外，不得把该例外扩展到辅助对象、race 状态、waiter、缓冲区、映射或同步资源。
- **终结点与清理顺序**：确认销毁/回收发生在合理的生命周期边界，覆盖成功、失败、重试、取消和提前返回路径。重点核对 PI 相关内存与 waiter 生命周期：参与者停止访问、同步/解除关联、资源回收之间的既有先后关系不得因重构而改变；缺少明确终结点或顺序依据时不得合入。历史上曾因重构漏回收 PI 内存导致 panic，相关变更须特别检查资源回收位置和退出路径。
- **核心代码标记与反汇编核对**：在审查记录中标出核心攻击函数，以及它们对应的资源准备、存活期和回收代码。每次触及核心攻击代码后的重构，都用 `tools/cmp_disasm.py` 对比已确认的基线二进制，并反汇编检查核心攻击代码和相关资源准备/回收代码的机器码及相对顺序；要求攻击代码与准备/回收之间的顺序保持不变。若字节差异无法证明不影响该不变量，停止该批次并调查，不以测试通过替代反汇编核对。
- **范围与证据**：上述追踪表、差异结论和基线标识记录在该批次计划或审查记录中。检查仅针对被触及的核心代码及其资源生命周期闭包，不要求每个无关改动重跑；但该范围属于攻击关键路径时，仍须满足本文件“验证门槛”中的完整 `cmp_disasm`、真机门禁及归档要求。

## 验证门槛

- 普通改动：`make -C src native-host-tests` + NDK 构建零警告 + `make -C src lint-tidy`。
- 攻击关键路径（waiter/race/payload/route/exec 流程）改动：
  1. `tools/cmp_disasm.py` 对比 8 个攻击函数，要求 IDENTICAL (strict) 或已复核的注解差异；
  2. 真机门禁（冷机、固定 CPU 对、单 route、KernelSU 未加载的干净启动）；
  3. 日志在设备 `Download/ghostlock-debug-log/<时间>/*.log.txt`（同目录另有
     `profile.conf`/`profile.bin`，记录本次生效配置与送入 native 的 GLK1 字节），确认 route 命中与写验证通过。
- 真机结果按 `docs/analysis/device-gates/*.md` 的格式归档（git 历史中有整套
  S/CPP/U01/NS\* 证据链样例）。
- `KERNEL-PANIC-01` 是已知环境/时序问题：同构建可 PASS/panic/PASS，判定因果要求同构建
  复现 + 冷机复跑，不要仅凭一次 panic 归因代码。
- 现实状态：Multicast（5.15）、TCP、Select 三条路径均已由开发者真机验证；新 profile
  未过真机不得标 supported。

## 文档约定

- 完整规范见 `docs/development/documentation-standards.md`（分类地图、命名与结构、中英写作、
  RFC 2119 用语、画图要求、计划/门禁模板、归档流程、检查清单；依据 ISO/IEC/IEEE 42010/15289/2651x、
  Diátaxis、DITA、Minimalism、Google style）。
- **结构与流程变化必须同步更新对应 Mermaid/UML 图**：L 级改动（route、跨层契约、会话/资源所有权、
  攻击阶段机、清理边界）必须画图；一个结构只保留一处权威图，其他文档链接它。
- 双语：`README.md` + `README_ZH.md`；`docs/**` 下有 `*_ZH.md` 对应的保持同步。
- 现行文档：`README.md`、`docs/kernel_profiles/*`、`docs/development/adding-a-component.md`、
  `docs/development/design-philosophy.md`（设计思想，改动前必读）、
  `docs/development/engineering-standards.md`（工程规范，做法与门槛）、
  `docs/development/documentation-standards.md`（文档规范）、`src/core/README.md`。
- 历史文档（已从工作树删除，需要时从 git 历史取回：`git show <commit>:<path>`）：
  - `docs/analysis/`：架构/迁移/解耦分析（routes、native-functions、native-cpp-current-uml、
    native-global-state、native-entrypoint-plan、environment-convergence-plan 等）
  - `docs/analysis/device-gates/`：S04–S15、CPP00–CPP17、U01、NSFUNC/NSMOD/NSMOD2、
    PROFILE-\* 门禁证据链
  - 根目录：`ARCHITECTURE.md`、`DECOUPLING_PLAN.md`、`DECOUPLING_LOG.md`、
    `PR_DESCRIPTION.md`、`RELEASE_NOTE.md`；`docs/pr-note-*`、`docs/release-note-v1.*`、
    `docs/development/native-modernization-plan.md`
  - `repro/xperia-first-success/`（Xperia 5.15 首攻 V1–V21 实验史）

## 排障

- **KernelSU 交接的判定，翻转后同时失效。** `kernelsu_init` 结尾执行 `setenforce(true)`，
  之后 root shell（`u:r:oppo_shell:s0`）读不到 `/proc/modules`、读不到 `dmesg`、`ls /data/adb` 被拒，
  连它自己的 drain 写入都失败（`can't create …txt.new: Permission denied`）。于是收尾的
  `grep -c '^kernelsu' /proc/modules`（日志里 `KSU-SUMMARY … kernelsu=0`）、`/data/adb/ksud`
  与 `su` 三项一起报假阴性，内核日志也停在翻转前。
  **2026-11-15 16:42 那跑是活样本**：日志里 `kernelsu=0`、`[!] KernelSU module not loaded`，
  脚本以 `DFRC=1` 退出、app 判 `RESULT=FAIL`；而同一开机的设备状态是 `su -c id` →
  `uid=0 context=u:r:ksu:s0`、`/data/adb/ksud` + `/data/adb/ksu/bin/{ksud,busybox,bootctl,resetprop}`
  + `ksu/lib/libadbroot.so` 全在、管理器已把 root 发给 app。**判定必须在翻转之前算，或者换成能活过
  翻转的通道**；多加几个检查项没用——它们依赖的是同一份、已经失去的权限。
  **当前 native 侧就是主线这套判定（未修）**，所以「日志报失败、设备上 root 可用」是常态：
  看设备状态，不要把 `DFRC`/`RESULT=FAIL` 当结论。
- **`ksud late-load` 会 double-fork 守护化**，父进程在模块插入前就返回 0，退出码不能当加载结果。
- **OPlus 系内核按路径拒绝 `/data` 下的 root exec**（`ROOTCHECK execve_block`，并留下
  `preempt_count 1`）。走 `/system/bin/lmkd` bind mount；`oplus_sepolicy_reload` 之后还有一段
  长度不固定的杀进程窗口，重试要留余量。
- **杀 root 的是内核，不是任何用户态守护。** `oplus_security_guard` 在 sys_exit tracepoint 里判
  「保存的 uid 是否小于 `cred->uid`」，命中就 `oplus_root_killed`（`.text+0x388`）打
  `Kill the process of escalation...` 并发 SIGKILL。**门是「凭据提升」（setuid/setreuid/setresuid
  一族），不是「是不是 root」**——所以 exploit 的 root shell 能连跑 55 s，而 `su` 与
  `ksud debug su` 毫秒级被杀、约 15 s 后重启。别再把这些入口的失败归因于 KernelSU 配置。
- **弹窗只是门面。** 「已阻止破坏行为」由 `com.oplus.exsystemservice`
  （`/system_ext/priv-app/OplusExSystemService`，uid 1000，**`CapEff=0`**）画，它没有杀进程的能力。
  `qsguard`（高通 SurfaceFlinger 看门狗）与 `vendor.dpmd`（数据端口管理器）都不是安全守护，
  别再当嫌疑人。
- **内核侧打补丁这条路已经证伪，别再走。** 现有写原语只有「零写」和「低字节 `0x00` 的指针写」，
  而守护的早退标志 `g_boot_state` 在 `.data..ro_after_init`、钩子计数是立即数、`.data` 里的
  两个 hook 数组全 `.text` 没有间接跳转去读、判定逻辑本身是 `.rodata` 跳表 + 内联代码。
  推理链见 `docs/analysis/oplus-guard-neutralisation-plan.md` §3D。
- **「打补丁」证伪不等于「卸载」证伪——卸载就是正解。** 上一条说的是现有写原语改不动**检查逻辑**；
  `delete_module` 是完全不同的一条杠杆，不需要写原语、不碰 setuid。2026-11-15 实测本机
  `grep -iE 'guard|harden' /proc/modules`：只有 `oplus_security_guard`（refcount **0**）、
  `oplus_secure_harden`（refcount 1，**由前者持有**，所以必须先卸前者否则 `EBUSY`）、
  `oplus_security_keventupload`、`oplusboot`；系统自带 `/system/bin/rmmod`（toybox）。
  `rmmod` 只需 `CAP_SYS_MODULE`，init_cred 本来就有，W1 之后又是 permissive。
  **root 脚本现在无条件卸这两个模块**（`write_root_script()` 里 `GUARD-UNLOAD` 段，位置在 policy
  fixup 与 KSU late-load 之前，`oplus_security_guard` 先、`oplus_secure_harden` 后）：
  只在 `/proc/modules` 里确实存在时执行，其他厂商等于空操作，失败不致命。
  判据是日志 `GUARD-UNLOAD md=… before=… rc1=… rc2=… after=…`，`after=0` 才算卸掉。
  卸掉之后同一跑的 `su` 才活得下来——16:42 那跑的 `uid=0 context=u:r:ksu:s0` 就是卸载之后的。
- **模块名对不上等于空操作——第三方「卸 guard」模块在本机是假的。** 流传的
  `unload_oplus_secure_guard_new` 打的是 `oplus_secure_guard_new`（新版 ColorOS 的
  `[secureguard_new][root_check]`，拦「真实 uid≠0 执行 `/data/adb/**`」）。本机**没有**这个模块，
  它的 `loaded()` 恒为假，只会打印 "already unloaded, nothing to do" 并退出——**装了、点了执行、
  显示正常，等于什么也没做**。看到它报成功不能当作 guard 已解除的证据，唯一判据是
  `/proc/modules` 里模块真的消失。
- **卸载只在当次开机有效。** 模块由 vendor 在开机时重新加载：2026-11-15 16:31 重启后
  `oplus_security_guard` / `oplus_secure_harden` 都在，而 `kernelsu` 不在列表里（KSU 始终靠 exploit
  晚加载）。要跨重启就得靠 KSU 模块或 init 阶段，不要指望 `rmmod` 持久。
- **晚加载 root 下 Zygisk Next / LSPosed 不生效，不是 ZN 本身坏了。** KSU 是 LKM，开机后才注入；
  `ksud late-load` 只补跑 `post-fs-data` / `services`，**不会重启 zygote**，所以 ZN 没有接管窗口：
  `zygiskd64 status` 里 `zygote_states:0`，`/data/adb/modules/zygisksu/log/znctx` 与 `modules_info`
  停在最后一次成功注入的开机（2026-11-22 17:06 是样本，那次的 dmesg 里有 `stop` → 框架重启 →
  `zn-daemon64` → `loaded zygisk_lsposed`）。补法是
  `su -c 'ksud post-fs-data; ksud services; setprop ctl.restart zygote'`：只重启 zygote，别用
  `stop`/`start`（SurfaceFlinger 和桌面一起重启），更别用 `ksud soft-reboot`（卸掉 LKM，root 直接没）。
  app 里对应 run 成功后的「让模块生效」入口（`ZygoteReload`，见
  `docs/analysis/zygote-reload-action.md`）；LSPosed 有 `system` 作用域模块时先禁掉，否则重启 zygote
  容易把 `system_server` 拖进崩循环。
- **地址对 uid 0 也是关的**：`/proc/modules` 的模块基址全是 `0x0`，`/proc/kallsyms` 的模块符号
  地址也全是 `0x0`，`/vendor/lib/modules` 与 `/sys/module/*/sections/*` 只有 root 能读。要拿到
  厂商模块就在 root shell 里 `cp` 出来，不要在用户态找基址。
- Gradle native 构建找不到 NDK：设 `ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` 或
  `local.properties` 的 `ndk.dir`。
- Rust 交叉编译 Android：必须用 rustup 工具链的 `rustc`（Homebrew rustc 缺
  `aarch64-linux-android` std），并 `rustup target add aarch64-linux-android`。
- 生成物统一在 `build/` 下；不要提交 `build/`、`*.so`、`local.properties`。
- 提交流程：分支 `very-not-stable-dev` → 上游 `main`；提交信息用
  `type(scope): summary`（feat/fix/docs/refactor/test/chore）。未经要求不要 commit/push。

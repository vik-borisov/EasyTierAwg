# CI

[English](CI.md)

| 触发方式 | Core | GUI | Mobile |
| --- | --- | --- | --- |
| 目标为 `main`/`develop` 的 PR，或 push 到这两个分支 | Linux x64、Windows x64、macOS ARM64 的 Core/Web `cargo check` | Linux 前端构建和 Rust 检查 | Android GUI 和 VPN 测试、ARM64 AWG 预览 APK |
| Push 到 `releases/**`，或手动触发 | 16 个目标和 Magisk 产物 | 7 个目标的安装包 | 4 个架构的 APK |

Test 运行 CI 脚本测试、fmt、clippy、WASI、Cargo.lock 检查，以及
`easytier`/`easytier-core` 的 Linux 测试（含 `three_node`）。全量模式还逐个
检查 `easytier` 的 feature，排除 `macos-ne`。推送到发布分支或手动运行 Test 时，
会启用 AWG 并验证 Linux TUN、WG/AWG 功能对等、混合组网故障切换，以及与两个固定版本
的 `amneziawg-go` 的互操作性。手动运行 Test 时，可勾选 `awg_benchmark` 来测量吞吐量、
延迟并比较调试版二进制文件的大小。

Linux 测试使用一个 runner，nextest 总并发度为 32。网络集成测试为每个测试
创建独立的 namespace 和网桥。子网代理用例最多同时运行八个；带宽测试、
使用宿主机全局网络状态的测试和时间敏感的连通性测试优先独占
执行，完成后再运行并发测试。

这四个 workflow 的构建和测试任务跳过 draft PR。普通构建和 Rust 任务可因
无关路径或重复内容而跳过。汇总检查为 `core-result`、`gui-result`、
`mobile-result` 和 `test`。

PR 仅在前端、Core 配置源码、schema 或构建配置变化时构建 Web 前端。
普通分支 push 仍构建 Web 前端。Core 检查独立运行；Web 的嵌入模式仅在
全量构建中编译。
Test 在普通模式下跳过前端构建，测试归档仅构建 Rust 包。

Linux runner 在本地编译和运行测试。Web 前端仅在全量模式上传。
Core 二进制、GUI 安装包、正式发布的 APK 和 Magisk 产物仅在全量模式上传。
普通 Mobile 检查使用临时密钥签名，并将设备测试 APK 上传为
`easytier-mobile-check-android-aarch64`。编译产物启用缓存。普通 push
不会取消全量构建。

## 每日构建

定时为北京时间 03:17，也可以在 `main` 上手动运行。分别检查 Core、GUI、
Mobile、Test：比较 main HEAD 与该 workflow 最近一次成功的
`workflow_dispatch` 提交，相同则跳过，不同或无成功记录则触发该 workflow。
每日 Core 构建设置 `sign_windows: false`。

Nightly 等待已触发的构建结束，失败任务自动重试一次。再次失败或取消会使
Nightly 失败并阻止发布，构建和等待任务的超时为三小时。四个组件在同一提交
上全部成功后，Nightly 使用该提交更新固定的 `nightly` 预发布版本，即使等待
期间 main 已有新提交。如果 main 在各次触发请求之间变化，导致构建提交不
一致，Nightly 会失败，需要重新运行。

`GITHUB_TOKEN` 触发的构建不会触发下游 `workflow_run` 任务，因此定时构建的
发布和重试直接由 Nightly 执行。维护者手动触发的 main 全量构建仍由完成事件
处理。也可手动运行 Nightly Release，使用 main HEAD 的现有成功构建直接发布。

Nightly 的产物名称和压缩包目录结构与版本发布保持一致。Core、Web 和 Magisk
ZIP 文件名包含构建提交中的版本号，例如 `easytier-linux-x86_64-v2.7.0.zip`。
GUI 安装包和 Android APK 保留原始文件名，不再套一层 ZIP。`SHA256SUMS`
包含所有下载文件的校验值。项目版本变化时产物下载地址也会变化，可通过固定的
`nightly` 发布页面查找当前文件。

## 手动构建与发布

需要仓库 Write 权限。在 Actions 分别运行 Core、GUI、Mobile、Test，选择 PR 分支
即可生成全量产物。该分支必须包含这些 workflow 定义。Fork PR 需要先在本
仓库建立临时分支。

手动 Core 构建默认开启 SignPath 测试签名（`sign_windows: true`）。
全量 macOS GUI 构建会签名和公证。

Release 是独立的手动 workflow。输入的 Core、GUI、Mobile、Test run ID 必须分别来自
正确的 workflow，且四个全量运行都已在同一提交上成功。它下载构建产物并创建
draft release。

手动运行 Mobile 时，勾选 `routing_test` 并留空 `routing_apk_run` 可额外构建一个 ARM64 APK。
它可与现有预览版同时安装，并使用独立的配置存储。使用已配置的签名密钥时，
应用 ID 为 `com.kkrainbow.easytier.awgpreview.routingtest`。CI 生成临时签名
密钥时会附加 `.r<RUN_ID>a<RUN_ATTEMPT>`，使每次尝试的 APK 可与此前版本并存。
从该次运行的产物中下载
`easytier-mobile-routingtest-aarch64`。

此选项还会在全新的 Android 14 模拟器上运行普通 x86_64 预览版 APK。两个具有
不同 UID 的测试应用分别验证标准模式、排除所选应用和仅允许所选应用。测试配置
在运行时生成，Linux AWG 对端与 APK 使用同一提交。测试检查虚拟网络流量、
MagicDNS 和 AWG 直连。可下载 `android-routing-results` 查看报告。勾选此选项
时，模拟器测试通过后 `mobile-result` 才会成功。
如果编译成功但模拟器测试失败，在产物仍然可用时选择 **Re-run failed jobs**
可以重用该次运行的二进制文件。

在功能分支上修改测试控制器后，可设置 `routing_test=true`，并将同一分支上此前
手动运行且 x86_64 编译成功的 Mobile run ID 填入 `routing_apk_run`。CI 核对源码提交、
APK 构建定义和产物摘要。仅允许路由测试、CI 文档及 Mobile workflow 发生上述
构建定义之外的变动。此模式重新编译 Linux 对端，在全新的模拟器上验证既有 APK，
并生成测试报告。最终验证时请留空 run ID，重新构建四种 ABI 和设备测试 APK。

## 其他 workflow

- OHOS 独立运行。相关 PR 运行桥接单测，并检查宿主平台和 ARM64 OHOS 的绑定。
  非 PR 构建生成并上传 HAR；发布和下游构建仍按原有主线/手动触发条件执行。
- Go、JavaScript Hosts、Nix 使用各自的路径过滤。
- Docker 手动触发，下载指定 Core 构建的产物并推送镜像。

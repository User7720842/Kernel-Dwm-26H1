# Kernel Dwm-26H1

**Windows 内核态 DWM 渲染研究框架（Kernel-mode DWM Rendering Research Framework）**

> 一个纯内核（Ring0）实现的 Windows 驱动框架：不创建任何设备对象，从内核直接定位并注入 `dwm.exe` 渲染链路，以 DWM 进程身份调用 D3D11 接口完成屏幕叠加绘制（线 / 框 / 圆 / 填充矩形 / 文本），并附带一整套不依赖常规 API 的内核内存读写、进程 / VAD 管理、注入与符号解析基础设施。
>
> **本项目仅用于内核驱动开发技术的研究与学习，请勿用于任何违法违规用途。**

---

## 目录

- [项目简介](#项目简介)
- [核心特性](#核心特性)
- [内核 DWM 渲染原理](#内核-dwm-渲染原理)
- [目录结构](#目录结构)
- [构建](#构建)
- [通讯协议](#通讯协议)
- [支持系统](#支持系统)
- [第三方组件](#第三方组件)
- [免责声明](#免责声明)

## 项目简介

传统的"内核绘制"方案通常借助 `DxgkDdiEscape`、共享内存 + 用户层 Present，或直接操作 GPU 通道实现。本项目走了另一条路：

- 驱动本体**全程不出现在常规检测面**上：不创建设备对象、不注册 IRP 派发，R3 ↔ R0 通讯通过**劫持冷门内核回调**完成；
- 由内核完成对 `dwm.exe` 的定位、内存申请与 DLL 手动映射（无任何线程 / 进程创建）；
- Hook `dwmcore!CComposition::Present` 与 `dxgkrnl` 的 `DxgkProcess` 虚表（`DxgkGetDeviceState`），在 DWM 自身的渲染线程上下文里，通过 `KiCallUserMode2` 机制**从内核发起用户模式调用**，直接驱动 DWM 进程内现成的 `ID3D11Device / ID3D11DeviceContext / IDXGISwapChain`；
- 每帧把 SwapChain 缓冲 `CopyResource` 到 Staging 纹理并 `Map` 出 CPU 指针，用自带的软件光栅器（位图字体 / 抗锯齿线条 / 椭圆）直接写像素，随后 Unmap 归还 —— **绘制内容随 DWM 合成上屏，无需自建交换链**。

整个链路（进程定位 → EPROCESS 解密 → CR3 切换 → PTE 映射 → 注入 → 内核调 D3D11 → 软光栅）全部在驱动内实现，是一个相当完整的现代 Windows 内核攻防技术研究样本。

## 核心特性

| 模块 | 能力 |
|---|---|
| **内存读写** | 自行 CR3 → PTE 页表翻译读写物理内存；带 PTE 备份 / 还原的分页管理；不依赖 `MmCopyVirtualMemory` 等常规 API |
| **进程管理** | `PsActiveProcessHead` 链表与 `MmPfnDataBase` 双路进程枚举；Win11 24H2+ EPROCESS（`DirectoryTableBase` 加密）解密；进程保护 / 句柄剥离 |
| **VAD** | VAD 树遍历、按模块名 / 大小查询基址、VAD 节点隐藏 |
| **注入** | APC 注入与通用 DLL 注入（手动 PE 映射 + CFG `LdrpDispatchUserCallTarget` 处理），全程内核侧完成 |
| **通讯** | 无设备对象：劫持 `NtSetCachedSigningLevel2` / `win32kbase!ApiSetEditionCreateDesktopEntryPoint` 等冷门回调作为隐秘通讯入口，Win7 走文件回调路径 |
| **键鼠** | 驱动级鼠标移动 / 点击、键盘点击（`mouclass` / `kbdclass` class-service 回调直调） |
| **窗口保护** | 基于 WFP（`fwpkclnt`）与 win32k 内部结构的窗口保护 / 解保护 |
| **HWID** | 磁盘序列号 / 网卡 MAC（NDIS filter 链）/ SMBIOS 表硬件标识伪装 |
| **内核 DWM 渲染** | 见下文 [内核 DWM 渲染原理](#内核-dwm-渲染原理) |
| **符号与对抗** | oxygenPDB 内核符号解析 + 特征码扫描双保险；内核函数指针以自研 128-bit RSA 加密存储、运行时解密；内核内存特征扫描与替换（可用于抹除既有 hook） |

## 内核 DWM 渲染原理

```
R3 客户端                          内核驱动 (RW_drv)
   │  CMD_START_KERNEL_DWM_DRAW        │
   ├──────────────────────────────────►│ ① 扫描 dwmcore.dll 定位 CComposition::Present
   │                                   │    扫描 ntdll 定位 _report_gsfailure 的 ContextRecord
   │                                   │ ② khook3: 复制 DxgkProcess 虚表并替换
   │                                   │    DxgkGetDeviceState → 内核 shellcode 回调
   │                                   │ ③ DWM 渲染线程命中虚表回调:
   │                                   │    GeneralCB → WrapMainCallback → TestRender
   │                                   │ ④ WrapRender: 以 DWM 身份 UCall D3D11
   │                                   │    QueryInterface(ID3D11Device/Texture2D)
   │                                   │    CreateTexture2D(Staging) → CopyResource
   │                                   │    Map() 取得 CPU 可写像素指针
   │                                   │ ⑤ RenderScene: TaskRecv 消费绘制任务
   │                                   │    ByteRender 软光栅写像素 → Unmap → 上屏
   │  CMD_Draw_LINE/Box/String/...     │
   ├──────────────────────────────────►│ ⑥ 命令写入 DRAW_INFO 环形缓冲，
   │                                   │    由 DWM 线程侧 R3DemoCallBack 转 TaskSender
   │  CMD_STOP_KERNEL_DWM_DRAW         │
   ├──────────────────────────────────►│ ⑦ 还原 Present 头字节、释放注入内存、
   │                                   │    释放 DxgkProcess 虚表 hook
```

关键点：

- **内核调用户态**：`kdxrender::Call2` 借用 `KiCallUserMode2` 风格的栈切换（自建内核栈控制块 + 修正 APC State + RC4 加密的跳板页），使内核线程在 DWM 进程上下文里执行 COM 调用后安全返回；
- **零线程注入**：注入 DLL 的入口由 DWM 自身的 `syscall` 返回路径上的 shellcode 触发（`KGetRspBase - 0x28`），全程不创建线程；
- **自适应多版本**：`CComposition::Present` 特征码覆盖 Win10 1607 ~ Win11 26H1 多个形态；SwapChain 内部结构偏移（`GetTableOff` / `GetContextOff`）按 Build 分支适配。

## 目录结构

```
Kernel Dwm-26H1/
├── drvMain.cpp                 # DriverEntry：全局初始化与功能装配
├── AsmCode/                    # 内联汇编接口（CR0/CR3/CR4/CR8/RFLAGS/MSR/RDTSC...）+ MASM 实现
├── Common/                     # R3↔R0 通讯：CommPackage 协议 + 回调劫持式注册
│   └── commStruct.h            #   全部命令（CMD）与通讯结构定义
├── Crypt/                      # 编译期字符串加密 + 自研 128-bit RSA（函数指针加密）
├── Dispatch/                   # 命令分发器（37 个 CMD → 各功能模块）
├── DWM/
│   ├── Draw/                   # ★ 内核 DWM 渲染核心
│   │   ├── InjectDwm.*         #   dwm.exe 定位 / 注入 / 释放，Present hook
│   │   ├── kdxrender.*         #   内核调 D3D11、渲染编排、绘制 API
│   │   ├── KCall.*             #   内核加载用户 DLL、进程上下文、KiCallUserMode2 支撑
│   │   ├── AsyncRenderTask.*   #   绘制任务共享缓冲（TaskSender / TaskRecv）
│   │   ├── LegacyRender.*      #   软件光栅器（线 / 椭圆 / 字体渲染）
│   │   ├── font.h / fontdata.h #   内嵌位图字体
│   │   ├── dwm_dlldata*.h      #   内嵌注入用 DLL 镜像（导出 Entry / exp_*）
│   │   ├── PeMapper.*          #   手动 PE 映射与导出解析
│   │   └── dx11.h / Math.h / myvector.* / pmcol.h
│   └── khook/                  # dxgkrnl DxgkProcess 虚表 hook（渲染回调入口）
├── PDB Analyze/                # oxygenPDB 符号解析；Gloable 单例：全部函数指针与结构偏移
├── PTE/                        # r0Memory：内核内存布局/VaType 位图/特征扫描替换
│                               # r3Memory：WC 内存共享
├── R3Mem/                      # PTE 覆写式跨进程隐蔽内存申请（PageHistory 可还原）
├── RW/                         # 物理内存读写核心、MMPFN 进程枚举、EPROCESS 解密
│   └── hde/                    # Hacker Disassembler Engine 64（第三方，长度反汇编）
├── Utils/                      # 特征码扫描（sd::）、安全读写（mem::）、字符串与进程工具
├── VAD/                        # VAD 树遍历 / 查询 / 隐藏 + 内核原生结构定义
├── oxygenpdb.lib               # PDB 解析静态库（构建依赖，随仓库分发）
├── RW_drv.sln / RW_drv.vcxproj # VS 工程文件（x64 驱动）
└── STRUCTURE.md                # 详细项目结构与调用关系文档
```

## 构建

**环境要求**

- Visual Studio 2022（17.8+）
- Windows 11 SDK (10.0.22621.0) + WDK 10.0.22621
- 工具集：
  - `Release|x64`：`WindowsKernelModeDriver10.0`（标准 WDK 工具集即可编译）
  - `Debug|x64`：`LLVM-MSVC_v143_KernelMode`，且额外依赖 `kcpueaxh.lib`（未随仓库附带，缺失时请移除该链接项或直接使用 Release 配置）

**步骤**

```text
1. VS2022 打开 RW_drv.sln
2. 选择 Release | x64
3. Build（首次编译 MASM 项 KernelAsm.masm 会自动参与构建）
```

> 内核驱动，加载需要测试签名模式（`bcdedit /set testsigning on`）或合法签名。调试建议配 WinDbg（内核）+ 双机或网络内核调试，**蓝屏风险自负**。

## 通讯协议

R3 客户端通过被劫持的内核回调入口提交 `CommPackage`（见 [Common/commStruct.h](Common/commStruct.h)）：

```c
typedef struct _CommPackage {
    ULONG64 Id;         // 包序号
    ULONG64 cmd;        // CMD_* 命令码
    ULONG64 Data;       // 命令参数结构指针（按命令解释）
    ULONG64 Size;       // 参数大小
    ULONG64 retStatus;  // 返回状态
} CommPackage;
```

命令覆盖：模块基址查询、跨进程内存读写 / 查询、进程保护、远程调用、进程 PID 模糊搜索、驱动级键鼠、VAD 查询、APC / 通用注入、内核内存与线程遍历、窗口枚举、内核内存申请、CR3 查询、TLS/TEB 指针、HWID 伪装，以及 DWM 渲染的启动 / 停止与各绘制原语（`CMD_Draw_*`）。

## 支持系统

- 目标平台：Windows x64（Win7 SP1 ~ Win11 26H1，见 [RW/RW.h](RW/RW.h) 中的版本宏）
- 重点适配：Win10 2004+ ~ Win11 24H2 / 25H2 / 26H1（EPROCESS 解密、`CComposition::Present` 特征、SwapChain 偏移均已按 Build 分支处理）
- 仅 x64；ARM64 工程配置存在但未实现

## 第三方组件

| 组件 | 说明 | 许可 |
|---|---|---|
| [HDE64](RW/hde/hde64.cpp) | Hacker Disassembler Engine 64，长度反汇编引擎，用于 inline hook 的指令长度计算 | © 2008-2009 Vyacheslav Patkov（版权头保留于源码） |
| [pstdint.h](RW/hde/pstdint.h) | 便携整数类型定义（取自 MinHook 分发版本） | © 2009-2017 Tsuda Kageyu，BSD（版权头保留于源码） |
| oxygenPDB | 内核态 PDB 符号解析库（二进制 `oxygenpdb.lib`） | 随仓库分发 |

## 免责声明

- 本项目**仅供内核驱动开发、Windows 内部机制与安全研究的学习交流使用**。
- 内核驱动操作（内存读写、hook、注入）存在导致系统崩溃（BSOD）或数据丢失的风险，请在虚拟机或测试机上运行，**风险自负**。
- 严禁将本项目用于任何违反法律法规或损害他人利益的用途（包括但不限于游戏作弊、入侵他人计算机系统）。使用本项目产生的一切后果由使用者自行承担。

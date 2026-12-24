# 解锁 Sharp AQUOS R2 compact 的 Bootloader

> **[English Version](README.md)** | 中文版

注意：本文档由 DeepSeek V4.1 Flash 1017/1214 辅助完成！

能够实现此操作要感谢很多人 — 参见 [致谢](#致谢)！

## 1. 更新到最新固件

root 漏洞只适配最新固件，所以请先更新。
[OTA 列表](https://gist.github.com/transaero21/2c36a23a6d845a0af90d958070b43a19)
（build -> build and package URL）。

将对应 build 的包下载到 `local-ota/packages/`（使用 URL 中的文件名），
或者不带 `--offline` 参数启动代理，让它从 Google 下载包。

```sh
python3 -m pip install cryptography protobuf
python3 local-ota/ota_proxy.py --offline --listen 0.0.0.0 --port 8443
```

在另一个终端中：

```sh
adb reverse tcp:8443 tcp:8443
adb shell settings put global http_proxy 127.0.0.1:8443
adb shell am start -a android.settings.SYSTEM_UPDATE_SETTINGS
```

点击**检查更新**并安装。手机时钟必须在 `2025-05-14` 或之后。

代理会用缓存的 Sharp 响应应答 checkin 请求，并从
`local-ota/packages/<原始文件名>.zip` 提供包。
不带 `--offline` 时，如果文件缺失会下载原始 URL。
包通过文件名解析，所以映射表无需编辑。

更新后：

```sh
adb shell settings put global http_proxy :0
adb reverse --remove tcp:8443
```

Google 可能会将代理使用的钥匙串条目列入黑名单。
如果更新检查失败，请恢复出厂设置，不要连接 Wi-Fi，
并在第一次 checkin 前运行代理。

## 2. 启用 OEM 解锁

在**开发者选项**中，勾选 **OEM 解锁**。这不仅仅是一个 UI 开关：
它会将 OEM 解锁位写入 `frp` 分区，bootloader 在接受
`fastboot flashing unlock` 之前会读取该位。

在刷入 ABL 之前打开它。如果关闭，Android 会将该位写回 `0`，
Fastboot 会拒绝解锁。

## 3. 临时 Root

该漏洞是 [GhostLock](https://github.com/hsh114514)（CVE-2026-43499）
对 4.9 内核的适配，逆向自 hsh114514 的工作。

`make -C root` 需要 Android NDK。如果 NDK 不在默认位置，
请设置 `NDK=/path/to/ndk`。

```sh
make -C root
adb push out/root-sharp-r2c /data/local/tmp/root-sharp-r2c
adb shell chmod 755 /data/local/tmp/root-sharp-r2c
adb shell /data/local/tmp/root-sharp-r2c root
adb shell "su -c 'id'"
```

预期输出：`uid=0(root) gid=0(root)`。Root 位于 tmpfs 中，重启后会消失。

## 4. 进入 EDL 模式

Sharp 官方的更新程序通过将 `NBSOFTUPDATEENABLED` 标记写入
`shdiag`（区域 3，偏移 `0x60`）来进入 EDL。
下次启动时 ABL 会看到该标记，选择 `IMEI_LOADER` 启动模式，
并移交给 Qualcomm EDL 而不是 Android。
`shdiag.py` 会写入标记、重新加密块并更新其 SHA-1 表，
因此修补后的镜像会被接受。

root 守护进程无法在 `/data/local/tmp` 中创建文件，
所以 dump 到 `/dev/kf/stage` 并从那里拉取。
从 `/data/local/tmp` 直接写回修补后的镜像是可行的。

```sh
adb shell "su -c 'dd if=/dev/block/by-name/shdiag of=/dev/kf/stage/shdiag.bin bs=4096'"
adb pull /dev/kf/stage/shdiag.bin shdiag.bin

./edl/shdiag.py enable shdiag.bin -o shdiag_edl.bin
adb push shdiag_edl.bin /data/local/tmp/shdiag_edl.bin

adb shell "su -c 'dd if=/data/local/tmp/shdiag_edl.bin of=/dev/block/by-name/shdiag bs=4096'"
adb reboot
```

手机会枚举为 Qualcomm EDL（`05c6:9008`）。该标记会保持设置直到第 7 步。

## 5. 加载 Firehose 编程器

[Katana](https://github.com/Daniel224455/katana) 是一个 BootROM 漏洞
（CVE-2021-30327），使手机接受测试签名的 Firehose 编程器。
其 payload 来自
[sdm845-payloads](https://github.com/Daniel224455/sdm845-payloads)。

构建 payload（需要 `aarch64-elf-gcc`）：

```sh
git clone https://github.com/Daniel224455/sdm845-payloads
cd sdm845-payloads
make PAYLOAD=coyote
python3 main.py -s sdm845 -p coyote
```

这会生成 `sdm845-exploit-coyote.elf`。然后克隆 Katana 并使用该
payload 和 `assets/` 中的编程器运行它：

```sh
git clone https://github.com/Daniel224455/katana
cd katana

python3 katana.py -s sdm845 \
  -e /path/to/sdm845-payloads/sdm845-exploit-coyote.elf \
  -f /path/to/sharp-pucci-unlock/assets/prog_firehose_ddr_845.elf
```

等待 `Loader uploaded successfully` 和 `Exploit finished!`。
手机保持 `05c6:9008`，现在处于 Firehose 模式。

## 6. 刷入解锁 ABL

[edl](https://github.com/bkerler/edl) 是 Firehose 客户端
（`pipx install edlclient`）。

```sh
edl w abl_a assets/abl-unlock.img
edl w abl_b assets/abl-unlock.img
```

两个槽位都会写入，因为活动槽位可能会改变。

如果在 Android 中无法勾选 OEM 解锁，可以在 EDL 中设置相同的位：

```sh
edl r frp frp.bin
python3 - <<'PY'
p = "frp.bin"
b = bytearray(open(p, "rb").read())
b[-1] = (b[-1] & ~1) | 1
open(p, "wb").write(b)
PY
edl w frp frp.bin
```

只有最后一个字节会改变。Fastboot 在启动时读取一次，
所以请在第 8 步之前执行此操作。

## 7. 退出 EDL 模式

清除标记，使下次启动进入 Android：

```sh
edl rs 6 512 shdiag_now.bin
./edl/shdiag.py disable shdiag_now.bin -o shdiag_off.bin
edl w shdiag shdiag_off.bin
edl reset
```

如果标记保持设置，每次启动都会返回 EDL。

## 8. 解锁

解锁用的 ABL 的 AVB 签名与官方 ABL 不一致（差异位于 AVB 校验链，而非
Secure Boot），AVB 校验失败，因此执行 `edl reset` 后无法启动系统。
此时 bootloader 会将当前启动槽位标记为不可启动，表现为指示灯按 R-G-B-W
（红、绿、蓝、白）顺序闪烁。请按住电源键和音量上（+）键，直到设备启动
并进入 Fastboot 模式。

```sh
fastboot flashing unlock
```

在手机上用音量键确认；这会清除用户数据。解锁后不再强制执行校验，
因此需要重新选择存放系统的启动槽位并检查状态：

```sh
fastboot set_active a
fastboot getvar unlocked
```

预期输出：`unlocked: yes`；如果系统安装在 B 槽，请在 `set_active` 中使用 `b`。
使用 `fastboot reboot` 重启。

如果保留工程版 ABL，也可以通过刷入 vbmeta 关闭 AVB。

如果 Fastboot 拒绝解锁，说明 OEM 解锁位已关闭；
请在 Android 中勾选它（第 2 步）或在 EDL 中设置该字节（第 6 步）。

## 致谢

- [Ruyue-Kinsenka](https://github.com/Ruyue-Kinsenka) — 可解锁 ABL
- [hsh114514](https://github.com/hsh114514) — GhostLock，CVE-2026-43499 适用于 4.9 内核
- [Daniel224455](https://github.com/Daniel224455) — Katana，CVE-2021-30327 适用于 SDM845
- DeepSeek V4.1 Flash 1017/1214 — 我爱开源 LLM :3

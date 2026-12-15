# Ghi chú tiến trình — GhostLock (CVE-2026-43499) trên Galaxy A05

> Ngày kiểm tra: 11/12/2026 · Người thực hiện: OpenCode agent
> Tài liệu gốc: `docs\ke-hoach-ghostlock-a05.md` (bản sao của
> `D:\deepseek_markdown_20261211_a34731.md`)

## 1. Trạng thái môi trường (đã xong)

- [x] Ổ `F:\` trống **794.6 GB** (yêu cầu ≥ 20 GB).
- [x] Tạo cây thư mục `F:\ghostlock-research\` theo §7
      (script: `docs\setup-folders.ps1`, chạy thành công).
- [x] ADB 37.0.0 (`D:\Android\Sdk\platform-tools\adb.exe`), Git
      (`C:\Program Files\Git`) đã có; thiết bị **R93WB0244PW** kết nối,
      trạng thái `device`.
- [x] WSL2 + **Ubuntu (WSL2)** đã cài sẵn (đang Stopped).
- [x] Clone `--depth 1` (read-only, không fork) vào `repos\`:
  - `NebuSec/CyberMeowfia` — source exploit GhostLock
    (`IonStack\CVE-2026-43499\exploit`, Apache-2.0).
  - `BuSung-dev/Root-My-Galaxy-Payloads` — pipeline port Samsung
    (profile + `docs\PORTING.md` + KernelSU artifacts).
  - `marin-m/vmlinux-to-elf` — công cụ trích symbol/offset.
- [ ] Chưa cài NDK vào `tools\` (mục 8.2/8.3 của kế hoạch).

## 2. Thông tin thiết bị (Bước 1 — đã lưu log)

| Mục | Giá trị |
|---|---|
| Model / platform | SM-A055F / codename **`a05m`**, `ro.board.platform=mt6768` (Helio G85, MT6769V/CZ) |
| Fingerprint | `samsung/a05mxx/a05m:15/AP3A.240905.015.A2/A055FXXUJDZJ1:user/release-keys` |
| Android / One UI | 15 / One UI 7 |
| Kernel đang chạy | **`6.6.127-android15-8-abA055FXXUJDZJ1-4k`** |
| Security patch | 2026-09-05 |
| Log | `logs\device-info.txt`, `logs\device-identity.txt` |

⚠️ **Lệch firmware:** zip cũ trong `firmware\A05\SM-A055F\` là
`SAMFW.COM_SM-A055F_XXV_A055FXXSIDZI3_fac.zip` (SIDZI3 — build cũ hơn,
kernel 6.6.89 theo ví dụ của kế hoạch), trong khi máy đang chạy
**JDZJ1** (kernel 6.6.127). SamMobile/SamFw có bản
`SM-A055F XXV A055FXXUJDZJ1` (~6.3 GB, One UI 7, patch 2026-09-05,
build 14/10/2026).

🐛 **Phát hiện thêm (11/12/2026):** file zip SIDZI3 kia **hổng hoàn
toàn** — quét 808 chunk × 8 MB, 0 byte khác 0 (file 6,775,841,621
bytes toàn số 0 → download hỏng từ trước, chỉ là placeholder).
→ **Đã xóa** sau khi JDZJ1 về và xác minh.

## 3a. Cập nhật môi trường (11/12/2026)

- [x] `tools\samloader\samloader.exe` **v2.2.0** (topjohnwu/samloader-rs)
      — tải firmware trực tiếp từ Samsung FUS (SamFw/SamMobile bị
      chặn bot khi fetch).
- [x] `check-update --model SM-A055F --region XXV --all`: bản mới nhất
      XXV là **KDZK1**; bản đang chạy **JDZJ1** =
      `A055FXXUJDZJ1/A055FOLMJDZJ1/A055FXXUJDZJ1/A055FXXUJDZJ1`.
- [x] **Download JDZJ1 xong + đã xác minh (11/12/2026):**
      `firmware\A05\SM-A055F\A055FXXUJDZJ1_XXV.zip` —
      6,790,787,530 bytes (6.32 GB), zip hợp lệ (PK/EOCD), 5 entries:
      `BL_`, `AP_..._meta_OS15`, `CP_...CP36872589`,
      `HOME_CSC_OLM_`, `CSC_OLM_` (mỗi file ~4 GB, tar.md5).
      Archive gốc `.enc4` đã được samloader giải mã on-the-fly.
      Log: `logs\samloader-download-jdzj1.log`.
      Ổ F còn **834.1 GB** trống sau khi xóa file SIDZI3 rỗng.
- [x] WSL2 Ubuntu 24.04: `bpftool v7.4.0` (symlink
      `/usr/local/bin/bpftool` ← `/usr/lib/linux-tools-6.8.0-155/`),
      `lz4 v1.9.4`, python3.12 + module `lz4`, llvm-nm/objdump,
      clang, git, make — đủ theo PORTING.md. Mount `/mnt/f` OK.
- [x] Đọc `Makefile` của Root-My-Galaxy-Payloads: cần
      `aarch64-linux-android35-clang` (API 35) → **NDK r27 đủ dùng**
      (r27 hỗ trợ API 35; PORTING.md ví dụ r29 nhưng không bắt buộc).
      Release size cap: 104128 bytes, build bằng `-Oz` + LTO sections.
- [ ] Còn thiếu: **NDK** trong `tools\` (chưa tải — chờ quyết định).

## 3. Hiện trạng hỗ trợ GhostLock (Bước 2 — đã xác minh)

- **Root-My-Galaxy-Payloads**: 27 target Samsung, **không có A05**.
  Gần nhất về kernel: S25-series `6.6.98`, A56 `6.6.102`,
  A36 `6.6.46` — không bản nào `6.6.127`.
- **CyberMeowfia** (`IonStack\CVE-2026-43499\exploit\src\targets\`):
  chỉ có target Pixel (blazer, caiman, comet, frankel, komodo,
  mustang, oriole, rango, tokay...) — chưa có Samsung.
- **Support feed** (`support\README.md`): khớp theo `Build.MODEL` +
  kernel 3 phần (vd `6.6.127`) → bắt buộc tạo profile riêng cho A05.
- Quy ước đặt target trong repo payload:
  `<platform-codename>-<PDA build>` → với máy này:
  **`a05m-A055FXXUJDZJ1`**.
- Kết luận khớp với kế hoạch (§5.3): **chưa có profile công bố cho
  A05**; con đường khả thi = tự port theo `docs\PORTING.md`
  (9 bước: firmware → boot.img.lz4 → kernel Image → vmlinux-to-elf
  + BTF → offset/slide/P0 fingerprint → build NDK → KernelSU module
  → feed).

## 3b. Trích xuất kernel + offsets (11/12/2026 — XONG)

Toàn bộ trong `build\extract-JDZJ1\` (scripts: `carve_kernel.py`,
`decompress_kernel.py`, `extract_btf.py`, `derive_offsets.py`):

- [x] AP tar → `boot.img.lz4` (sha256 `b7de4cd0…7b4b5`) → `lz4 -d` →
      `boot.img` 33,554,432 B (header v4, `ANDROID!`, page 4096).
- [x] Kernel gzip 14,090,056 B → gunzip → **`kernel_raw` 33,720,832 B
      (0x21D0000)**; ARM64 Image header: `text_offset=0`,
      `image_size=0x21d0000`, `flags=0xa`, magic `ARM\x64`.
- [x] `vmlinux-to-elf` **1.4.0** (pip venv `tools\pyenv` — cần cài
      thêm `python3.12-venv` trong WSL): base
      **`0xffffffc080000000`**, khôi phục **118,497 symbols** →
      `vmlinux.elf`, `vmlinux.nm`.
- [x] BTF raw blob `[0x16ee23c, 0x1ce10cb)` (6,237,839 B) →
      `bpftool btf dump format raw/c` → `vmlinux-btf.raw`, `vmlinux-btf.h`.
- [x] `SLIDE_TRACEFS_EVENT_ID = 109` (đọc trực tiếp trên máy).
- [x] **`derive_offsets.py` → `local-patches\a05-port\patch\offsets.json`
      (117 keys)** — symbol offsets + layout BTF + hằng cố định +
      provenance (hash, config, vermagic).

### Phát hiện quan trọng

| Mục | Giá trị | Ghi chú |
|---|---|---|
| `CONFIG_ARM64_VA_BITS` | **39** (không phải 48!) | đọc từ `/proc/config.gz` trên máy (GKI có IKCONFIG) → `VMEMMAP_START = -(1<<(39-6)) = 0xfffffffe00000000` (công thức 6.6 memory.h); `P0_PAGE_OFFSET`/`DIRECT_MAP`/`KSNITCH` = `0xffffff8000000000..0xffffff9000000000` như q4 (39-bit) |
| `task_struct.usage/prio/normal_prio` | `0x30 / 0x74 / 0x7c` | **KHÁC pa3q** (`0x40/0x84/0x8c`) — đúng cảnh báo "do not reuse values" |
| `task_struct` còn lại + `file_operations` + `rt_mutex_waiter` + `configfs_buffer` + `cred` + workqueue | **giống hệt pa3q** | cùng dòng GKI 6.6 |
| `SLIDE_TRACEFS_WORKER_CALLER_OFF` | `0xd4614` | objdump `worker_thread`, đúng 1 lệnh `bl schedule` |
| `nfulnl_logger.name` | `"nfnetlink_log"` ✓ | verify pointer từ image |
| `loggers[0][1]` | 0 trong image | nap runtime (`nf_loggers[]`) — chỉ ghi nhận |
| Kernel config | `FUTEX_PI=y`, `PREEMPT=y`, `MODVERSIONS=y`, 4K pages, `RANDOMIZE_BASE=y` | đủ điều kiện exploit |
| vermagic dự kiến | `6.6.127-android15-8-abA055FXXUJDZJ1-4k SMP PREEMPT mod_unload modversions aarch64` | build `Wed Oct 14 11:08:00 UTC 2026` (từ `uname -v`) |
| `SKB_DATA_DELTA` | `-0xe80` (default) | pa3q 6.6 cũng dùng; một số target 6.1/S928 dùng `-0x1000` → verify hardware |

### Còn lại cho phase 2 (theo `_todo_phase2` trong offsets.json)

- `P0_PHYS_OFFSET` + `P0_KERNEL_PHYS_LOAD`: trích `sboot.bin.lz4` từ
  BL tar (PORTING §4).
- `SLIDE_P0_OFFSET_CANDIDATES` + `p0_fingerprint.h`: chạy
  `generate_p0_fingerprint.pl` (slides `0x000000..0x1f0000` bước
  `0x10000`, 8 qwords tại `0x000..0xe00`).
- `SLIDE_PSELECT_WORD_SHIFT`: disassembly `do_pselect6` (default 0).
- NDK r27 vào `tools\` → tạo `target.h` + build.

## 3c. Phase 2 — hằng số + SHIFT + fingerprint + target.h (11/12/2026 — XONG)

### 3c.1 offsets.json mở rộng: 117 → 124 keys, `_todo_phase2` → `_resolved_phase2`

| Key | Giá trị | Nguồn |
|---|---|---|
| `P0_PHYS_OFFSET` | `0x40000000` | zoneinfo start_pfn 262144 × 4096; BL/lk DTB memory node |
| `P0_KERNEL_PHYS_LOAD` | `0x40080000` | vendor_boot v4 header kernel_addr @0x10 (ramdisk 0x47c80000); delta load `0x80000` ≠ a15's 0 |
| `MM_STRUCT_SZ` / `MM_ORDER` | `0x500` / `3` | /proc/slabinfo mm_struct objsize 1280 (25 obj/slab, 8 pages) — **BTF sizeof 1216 không phải slab objsize** |
| `KMALLOC_CGROUP_TYPE` / `KMALLOC_CACHE_TYPES` | `2` / `3` | BTF enum `kmalloc_cache_type` (NR=3) + symbol-gap: `kmalloc_caches` @0xffffffc08160b150, gap 336 B → [3][13] ptrs (312 B) fit, [4][13] (416 B) không → **override default 4 của common.h** |
| `SLIDE_PSELECT_WORD_SHIFT` | **`0`** | suy ra từ disassembly (3c.2) |

(`SKB_DATA_DELTA −0xe80` và `VMEMMAP_START 0xfffffffe00000000` giữ nguyên,
đánh dấu TODO verify hardware.)

### 3c.2 SHIFT = 0 — bằng chứng disassembly (scan_lk39–44, vmlinux.elf JDZJ1)

- Chuỗi futex: `__arm64_sys_futex` frame **0x70** → `do_futex` frame
  **0x60** (`sub sp, sp, #0x60` @0xffffffc080194da0 — sửa bản ghi chú cũ
  0xa0) → `futex_wait_requeue_pi` frame **0x1c0**.
  Waiter @ `fwrp_sp + 0x90`: x2 trước `bl rt_mutex_wait_proxy_lock`
  (0xffffffc080197b3c→7b4c); x1 trước `bl rt_mutex_cleanup_proxy_lock`
  (7b64→7b6c); slot `sp[0x90..0x100)` zeroed = 0x70 = sizeof(rt_mutex_waiter).
  ⇒ stale waiter = `entry_sp − (0x70+0x60+0x1c0) + 0x90` = **entry_sp − 0x200**.
- Chuỗi pselect: `__arm64_sys_pselect6` frame **0x90** (bl `core_sys_select`
  trực tiếp @0xffffffc0803cc194) → `core_sys_select` frame **0x1f0**;
  buffer tại `core_sp + 0x80` (`add x20, sp, #0x80`), vùng 256 B zeroed
  sp+0x80..0x180; per-set byte x25 = 0x28 (nfds=320); in/out/ex @ +0x00/0x28/0x50.
  ⇒ stack_fds = `entry_sp − (0x90+0x1f0) + 0x80` = **entry_sp − 0x200**.
- `shift = (waiter − stack_fds)/8 = 0` — khớp mọi target android15-6.6
  non-LEGACY. Phương pháp = S928U1 doc (lines 237–245); ở đó hardware
  verify ra shift 3 (waiter E−0x1e8 vs stack_fds E−0x200) — A05 hai bên
  đều −0x200 ⇒ 0.
- Cùng-thread ✓: `slide_waiter_thread` (slide_app.c:1827) làm
  FUTEX_WAIT_REQUEUE_PI (line 1858) rồi gọi `slide_pselect_stack_copy()`
  (line 1896) — cùng kernel stack, phép toán E-based hợp lệ.
- Words table (slide_app.c:984–1016, non-legacy): lock = word 11;
  `global_word = SHIFT + waiter_word` (825–827) ⇒ SHIFT ≤ 1 = (14−13) ✓.

### 3c.3 p0_fingerprint.h — đã sinh + verify

`perl tools/generate_p0_fingerprint.pl kernel_raw 0x1f0000` →
`local-patches\a05-port\src\targets\a05m-A055FXXUJDZJ1\p0_fingerprint.h`:
**"verified 32 rows and 256 source qwords at probe 0x1f0000"** — 32 slide
(0x000000..0x1f0000 bước 0x10000) × 8 qwords tại 0x000..0xe00; readback
độc lập đạt. Probe page bắt đầu `e006 40f9 1f01 0072` (mã lệnh hợp lệ).

### 3c.4 target.h — đã viết theo template a36xq + validate

`local-patches\a05-port\src\targets\a05m-A055FXXUJDZJ1\target.h`:

- Template **a36xq-A366WVLS3AYG1** (android15-6.6, non-LEGACY,
  KMALLOC_CACHE_TYPES 3, sequential P0 candidates, TRACEFS_EVENT_ID 109);
  psq làm tham chiếu cấu trúc phụ.
- Offsets A05 riêng: `FAKE_TASK_USAGE/PRIO/NORMAL_PRIO = 0x30/0x74/0x7c`
  (khác 0x40/0x84/0x8c của psq/a36xq — đúng nguyên tắc "do not reuse");
  `STRUCT_SLAB_CACHE_OFF 0x08` (BTF A05; r12s/e1s dùng 0x18 — khác thế hệ);
  PI fields (0x90c/0x920/0x930/0x938) + task_group 0x348 giống GKI.
- `FOPS_IOCTL_OFF 0x48` trực tiếp (theo offsets.json) thay alias
  `FOPS_UNLOCKED_IOCTL_OFF`; `SIZEOF_FILE_OPERATIONS 0x108` (= BTF 264).
- Non-LEGACY waiter: `FAKE_WAITER_* = 0x18/0x20/0x28/0x40/0x48/0x50/0x58/0x60/0x68`,
  `FAKE_WAITER_LAYOUT_SIZE` = WW_CTX+8 = 0x70 = STRUCT_RT_MUTEX_WAITER_SIZE ✓;
  `LEGACY/COMPACT_RT_MUTEX_WAITER` = 0 (default common.h).
- Logger/boot-id wiring a15-style: `SLIDE_NFULNL_LOGGER_NAME_OFF 0x0159b92c`
  ("nfnetlink_log" @22657324), `..._OBJECT_OFF 0x01e32060`,
  `SLIDE_RANDOM_TABLE_BOOT_ID_DATA_PTR_OFF 0x01f58d78`,
  `SLIDE_SYSCTL_BOOTID_OFF 0x0211cf28`, `SLIDE_TRACEFS_WORKER_CALLER_OFF 0xd4614`.
- `SLIDE_P0_OFFSET_CANDIDATES` sequential 0x000000..0x1f0000 (32 giá trị,
  mẫu a15/e3q/a36xq) + `SLIDE_MAX_ATTEMPTS 32`; oracle APP_PAYLOAD theo
  a36xq (probe 0x1f0000, bank geometry 0x1000/0x5200/0x100, delays).
- `BUILD_FINGERPRINT "samsung/a05mxx/a05m:15/AP3A.240905.015.A2/A055FXXUJDZJ1:user/release-keys"`.
- Physical: `P0_PHYS_OFFSET 0x40000000`, `P0_KERNEL_PHYS_LOAD 0x40080000`;
  VA_BITS 39: `VMEMMAP_START 0xfffffffe00000000`,
  DIRECT_MAP/KSNITCH `0xffffff8000000000..0xffffff9000000000`;
  `KIMAGE_TEXT_BASE 0xffffffc080000000`.

**Validate** (`build\extract-JDZJ1\validate_target.py`): đối chiếu mọi
define số trong target.h với offsets.json → **checked = 107, fails = 0**.
Key json không có define tương ứng (đều đã lý do): `CRED_*`,
`STRUCT_CRED_SIZE/TASK_STRUCT_SIZE/RT_MUTEX_WAITER_SIZE/CONFIGFS_BUFFER_SIZE`
(chỉ tham khảo — code không tham chiếu, đã grep), `SLIDE_LOGGERS_0_1_OFF`
(image = 0, nap runtime bù), `SKB_DATA_DELTA` (target.h khai báo
`(-0xe80LL)` = −3712 ✓), `SLIDE_INIT/ROOT_TASK_GROUP_OFF` (alias symbolic).

### 3c.5 Build NDK — THÀNH CÔNG (11/12/2026)

**Sự cố NDK:** `tools\android-ndk-r27c\...\bin\clang` giải nén bằng công cụ
Windows thành **file text 8 byte** `"clang-18"` (symlink trong zip bị mất
→ wrapper `aarch64-linux-android35-clang` exec ra text script →
`clang-18: error: no input files`). **Fix:** giải nén lại zip bằng
`unzip -o` trong WSL2 (`fix_ndk.sh`) → symlink `clang -> clang-18` chuẩn,
`clang --version` = Android (12470979) clang 18.0.3 target
aarch64-linux-android35 ✓.

**Build** (`build_a05.sh`: stage repo → `build\a05-build\` bằng tar bỏ
`.git`, overlay `local-patches\a05-port\src\targets\a05m-A055FXXUJDZJ1`,
chuẩn hoá CRLF→LF cho Makefile do `core.autocrlf=true` của clone Windows,
rồi `make all release`):

| Artifact | Size | Ghi chú |
|---|---|---|
| `cve-2026-43499-app.so` | 126,576 B | payload app-domain (feed) |
| `cve-2026-43499-app.release.so` | **104,128 B** | đúng gate `APP_RELEASE_SIZE` (truncate chạy = `stat ≤ 104128` ✓) |
| `cve-2026-43499` (preload) | 106,272 B | |
| `cve-2026-43499-root` | 26,896 B | su_daemon/UMH helper |

**Không warning/error** — compile sạch ngay lần đầu với target.h mới.
Copy vào `artifacts\a05m-A055FXXUJDZJ1\` (4 file).

## 4. Bước tiếp theo (mapping §11 của kế hoạch)

1. [x] Tải firmware `A055FXXUJDZJ1` (XXV) về
       `firmware\A05\SM-A055F\` — **xong**, qua samloader-rs v2.2.0
       (SamFw/SamMobile chặn bot khi fetch trực tiếp).
2. [ ] Cài toolchain trong WSL2 Ubuntu: `python3`, `lz4`, `bpftool`,
       `llvm` (nm/objdump) — **đã xong**; tải **NDK** vào
       `tools\android-ndk-r27` (mục 8.2–8.3) — **còn thiếu**.
3. [x] Trích `boot.img.lz4` từ AP tar → giải nén → kernel Image;
       chạy `vmlinux-to-elf` + extractor BTF — **xong, xem §3b**;
       offsets/layout → `local-patches\a05-port\patch\offsets.json`.
4. [x] Lấy `P0_KERNEL_PHYS_LOAD` — **đã có**: vendor_boot v4 header
       kernel_addr `0x40080000` (không cần sboot); `P0_PHYS_OFFSET
       0x40000000` từ zoneinfo/DTB; `SLIDE_TRACEFS_EVENT_ID = 109` —
       đã đọc trên máy.
5. [~] Tạo `local-patches\a05-port\src\targets\a05m-A055FXXUJDZJ1\
       {target.h, p0_fingerprint.h}` — **đã viết + validate 107/107**
       (xem §3c); còn: build NDK → `build\`, đẩy qua ADB test.
6. [ ] Ghi kết quả vào `logs\`; nếu ổn → đóng gói + KernelSU module
       (vermagic `6.6.127-android15-8...`).

## 5. Ghi chú kỹ thuật

- Kernel A05 = **GKI android15-6.6** (Samsung) → cùng họ android15-6.6
  với S25 (6.6.98): layout cấu trúc nhiều khả năng tương thích, nhưng
  **offset phải trích từ đúng vmlinux JDZJ1** (PORTING.md: "Do not
  reuse its values for another build").
- Máy là **MediaTek mt6768** (không phải Snapdragon/Exynos) → kiểm tra
  thêm khi port: `CONFIG_MODVERSIONS`, route tracefs, và các offset
  riêng của driver MTK không ảnh hưởng exploit path (chỉ dùng
  netfilter `nfulnl_logger`, `ashmem`, `pipe`, `selinux`).
- Repo payload yêu cầu NDK r27+ (`ANDROID_NDK_HOME`); build ra
  `cve-2026-43499-app.so` cố định kích thước (release).
- Tuân thủ §10: repos để nguyên remote, mọi sửa đổi chỉ trong
  `local-patches\a05-port\`.

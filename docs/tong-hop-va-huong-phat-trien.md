# Tổng hợp dữ liệu nghiên cứu & Hướng phát triển — GhostLock trên Galaxy A05

> Ngày: 15/12/2026 · Tổng hợp từ: `ke-hoach-ghostlock-a05.md`,
> `ghi-chu-tien-trinh-2026-12-11.md`, `ghi-chu-tien-trinh-2026-12-14.md`,
> `logs\`, `build\extract-JDZJ1\`, `local-patches\`, `artifacts\`.
>
> Mục đích: một chỗ duy nhất để lấy toàn bộ dữ liệu nghiên cứu ra xem
> trạng thái, và làm căn cứ chọn hướng phát triển tiếp.

---

## 1. Bối cảnh & mục tiêu

| Mục | Nội dung |
|---|---|
| Lỗ hổng | **CVE-2026-43499 (GhostLock)** — Use-After-Free trong `rtmutex` / `futex` priority-inheritance (`FUTEX_CMP_REQUEUE_PI`) |
| Cơ chế | Dangling `pi_blocked_on` trỏ `rt_mutex_waiter` đã free trên kernel stack → fake waiter qua `pselect()` stack reclaim → **ghi kernel tùy ý** → root |
| Thiết bị | Samsung Galaxy A05 — **SM-A055F**, codename `a05m`, MediaTek **mt6768** (Helio G85), Android 15 / One UI 7 |
| Kernel | **6.6.127-android15-8-abA055FXXUJDZJ1-4k** (GKI android15-6.6, VA_BITS=39, 4K page, `FUTEX_PI=y`, `PREEMPT=y`) |
| Bài toán | Chưa có profile công khai nào cho A05 (Root-My-Galaxy-Payloads: 27 target, gần nhất S25 `6.6.98` / A56 `6.6.102` / A36 `6.6.46`) → **tự port** theo `docs\PORTING.md` (9 bước) |
| Quy tắc | Repos **read-only** (không fork/PR/push); mọi sửa đổi chỉ trong `local-patches\a05-port\`; dữ liệu bắt buộc nằm trên `F:\ghostlock-research\` |

**Trạng thái hiện tại: bước 1–6 của pipeline port đã xong** (firmware →
kernel extract → offsets → target.h → build NDK → chạy trên máy). Đang ở
giai đoạn **cơ chế hoá oracle gate** (run14→run31): write primitive đã
chứng minh HIT stochastic, chưa phải deterministic; chưa vào endgame (root).

---

## 2. Dữ liệu đã thu thập (snapshot)

### 2.1 Thiết bị & firmware

| Mục | Giá trị |
|---|---|
| Fingerprint | `samsung/a05mxx/a05m:15/AP3A.240905.015.A2/A055FXXUJDZJ1:user/release-keys` |
| Security patch | 2026-09-05 · ADB serial `R93WB0244PW` |
| Firmware đang dùng | `A055FXXUJDZJ1_XXV.zip` — 6,790,787,530 B, tải qua **samloader-rs v2.2.0** (SamFw/SamMobile chặn bot) → `firmware\A05\SM-A055F\` |
| Firmware mới nhất XXV | **KDZK1** (chưa tải — xem §5.D) |
| Bài học | Zip SIDZI3 cũ là **placeholder toàn số 0** (6.77 GB, 0 byte khác 0) → đã xóa; luôn verify zip sau khi tải |

### 2.2 Kernel extraction (`build\extract-JDZJ1\`)

| Bước | Kết quả |
|---|---|
| AP tar → `boot.img.lz4` → `boot.img` | 33,554,432 B, header v4 |
| Gunzip kernel → `kernel_raw` | 33,720,832 B (0x21D0000), `text_offset=0` |
| `vmlinux-to-elf` 1.4.0 | base `0xffffffc080000000`, khôi phục **118,497 symbols** → `vmlinux.elf`, `vmlinux.nm` |
| BTF blob `[0x16ee23c, 0x1ce10cb)` | 6,237,839 B → `vmlinux-btf.raw`, `vmlinux-btf.h` (bpftool) |
| `derive_offsets.py` | **`local-patches\a05-port\patch\offsets.json` — 124 keys** + provenance (hash, config, vermagic) |
| `validate_target.py` | đối chiếu target.h với offsets.json: **checked = 107, fails = 0** |

### 2.3 Build (NDK r27c, clang 18.0.3, API 35, WSL2)

| Artifact | Size | Ghi chú |
|---|---|---|
| `cve-2026-43499-app.so` | 126,576 B | payload app-domain (feed) — bản đang test trên máy |
| `cve-2026-43499-app.release.so` | **104,128 B** | đúng gate `APP_RELEASE_SIZE` |
| `cve-2026-43499` (preload) | 106,272 B | |
| `cve-2026-43499-root` | 26,896 B | su_daemon / UMH helper |

Copy vào `artifacts\a05m-A055FXXUJDZJ1\`. Compile sạch lần đầu, không
warning. Sự cố NDK đã sửa: zip giải nén bằng công cụ Windows làm mất
symlink `clang → clang-18` → giải nén lại bằng `unzip -o` trong WSL2
(`fix_ndk.sh`).

---

## 3. Kết quả nghiên cứu chính (run14 → run31)

### 3.1 Write primitive — ĐÃ chứng minh hoạt động

- Primitive: rb-erase ghi `*(target+0) = parent` vào `__rb_parent_color`
  của child (`rb_erase @ 0xffffffc081015f40`).
- Oracle: marker `"RMG-P0-ORACLE-GATE"` ghi vào word của pipebuf ring slot;
  pipe read thấy marker = **clean hit** (`hits/changed = 1/0`).
- Geometry: `PIPE_OBJECT_SIZE = 0x800`, 16 obj/slab, `PIPE_DRAIN =
  PIPE_RECLAIM = 240`; gate index configurable qua `SLIDE_GATE_OBJECT_INDEX`
  (0..15, mặc định 1).

### 3.2 Sweep đầy đủ idx 0..15 (run31, binary mới + `SLIDE_SKIP_MISC_FOPS_SLOT=1`)

| Kết quả | idx |
|---|---|
| **HIT** (11/16) | 0, 1, 2, 4, 5, 6, 7, 8, 10, 11, 14 |
| Miss ×4 attempts | 9, 12, 15 |
| Chết giữa chừng (cả ở attempt 2) | 3, 13 |

**Phát hiện mạnh nhất:** cùng một idx **đảo chiều giữa các run**
(idx8 run30 miss → run31 HIT; idx9 HIT → miss; idx0/4 run21 miss → run31
HIT@3) ⇒ hit là **stochastic theo attempt/boot** (layout slab), không phải
thuộc tính cố định của ring. Attempt hit rải đều 1–4.

### 3.3 Bảng giả thuyết

| Giả thuyết | Nội dung | Trạng thái |
|---|---|---|
| **H2 ring-hole** | Ring #idx là lỗ trống slab ⇒ write landed nhưng không pipe nào thấy | **Bác bỏ mạnh** (run31: 11/16 HIT, đảo chiều giữa các run). `0/0` = miss **xác suất** |
| **H4 read path hỏng** | Ashmem-fd ARW luôn trả `n=0` | **Đã giải**: chết *by construction* trong DIAG — `ashmem_misc.fops` chưa redirect nên fd dump có `f_op = ashmem_fops`, `asma->size==0` ⇒ EOF. Không phải bug riêng của a05 |
| Write miss | rb-erase không cập nhật word | **Chưa phân định được** — cần read path hết mù (slot-2 sống hoặc FRESH branch) |

### 3.4 Cái chết (device drop) — đã giải một phần

- Verdict: **run-induced**, không phải scheduled reboot theo uptime
  (idle-control #1 sống 331 s; #2 sống 434.5 s rồi **chết 27 s sau khi run
  kế tiếp bắt đầu**).
- Kill zone = **pha write-child consume nói chung**, điểm chết biến thiên
  (`deadlock-accepted` ↔ `consume-sched-enter`); với `skip=1` chết chuyển
  sang slot-0/slot-1.
- **Pattern đáng chú ý: 2/2 lần chết đều ở attempt 2 = `delay=20000`**
  (delay ngắn nhất; A1=25000, A3=30000) → nghi do ít heap-quiet slack ⇒
  reclaim aggressive hơn.
- Reboot của device: Samsung `AutoRebootService` (Device Care) +
  `softdog.soft_margin=100 softdog.soft_panic=1`; LK ghi `reboot reason=4`
  (software reboot, không panic).
-Writer kẹt thật trong `pselect6` (timeout 100 ms phải tự wake nhưng vắng
  mặt ≥2 s) — không phải mất dòng trace.

### 3.5 Hạ tầng debug đã dựng (tái sử dụng được)

- `run_a05.ps1` — runner chính thức + `IdleTimeoutSec=180` (trước đó block
  vĩnh viễn khi child im lặng).
- `sweep_gate_index.ps1` + `summarize_run21_sweep.ps1` — sweep idx, tự
  `wait-for-device` + adb push + verify `strings | grep misc-fops-slot`
  (bài học **stale-binary**: `rebuild_and_copy.sh` chỉ cp vào PC).
- `heartbeat.sh` v2→v4 (device-side, sống qua reboot: uptime + MemAvailable
  + `TID:STAT:WCHAN:COMM`; bẫy comm-cắt-15-ký-tự: grep `43499` chứ không
  phải `cve43499`).
- `capture-stalls.sh` v1→v4 + `watch_stall.ps1` — SNAP `ps -A -T` (định
  danh được leak-child R-state: `clone_controlled_leak_child`, ~170 threads
  `futex_wait_queue`; 803 thread parked `sigsuspend` là mm-holder bình
  thường).
- Logcat streamer, dropbox `SYSTEM_LAST_KMSG` (chỉ giữ early-boot của boot
  mới), `/proc/<tid>/stack` = permission denied (production build, không
  `adb root` được) ⇒ dùng `wchan` + `syscall` + `State`.

### 3.6 Disasm đã gom (`build\extract-JDZJ1\run24-disasm\`)

| Mục | Giá trị |
|---|---|
| `max_lock_depth` | **1024** ⇒ PI chain bị bound, không treo vô hạn; stall nghiêng về rq-lock/PI contention |
| Chuỗi futex frame | `__arm64_sys_futex` 0x70 → `do_futex` 0x60 → `futex_wait_requeue_pi` 0x1c0; waiter @ sp+0x90 |
| Chuỗi pselect frame | `__arm64_sys_pselect6` 0x90 → `core_sys_select` 0x1f0; buffer @ sp+0x80 |
| ⇒ `SLIDE_PSELECT_WORD_SHIFT` | **0** (cả hai đều entry_sp − 0x200) |
| Consumer | `sched_setattr_tid(SCHED_BATCH, nice=(calls%19)+1)` (util.c:611) |

---

## 4. Bảng hằng số / offset quan trọng (tra nhanh)

| Constant | Giá trị | Ghi chú |
|---|---|---|
| `KIMAGE_TEXT_BASE` | `0xffffffc080000000` | vmlinux-to-elf base |
| `VMEMMAP_START` | `0xfffffffe00000000` | VA_BITS **39** (đọc `/proc/config.gz`) |
| `P0_PHYS_OFFSET` | `0x40000000` | zoneinfo start_pfn 262144 × 4096 |
| `P0_KERNEL_PHYS_LOAD` | `0x40080000` | vendor_boot v4 header |
| `SLIDE_PSELECT_WORD_SHIFT` | `0` | disasm, ghi-chu-12-11 §3c.2 |
| `FAKE_TASK_USAGE / PRIO / NORMAL_PRIO` | `0x30 / 0x74 / 0x7c` | **KHÁC pa3q** (0x40/0x84/0x8c) — không reuse giá trị giữa build |
| `ASHMEM_MISC_FOPS_OFF` | `0x1f9c540` | trường `.fops` của `ashmem_misc` |
| `ASHMEM_FOPS_OFF` | `0x12464a8` | |
| `CONFIGFS_READ_ITER_OFF` | `0x46f740` | `.read` slot = 0 (khác bẫy q4q) |
| `SLIDE_TRACEFS_WORKER_CALLER_OFF` | `0xd4614` | objdump `worker_thread` |
| `STRUCT_SLAB_CACHE_OFF` | `0x08` | khác r12s/e1s (0x18) — khác thế hệ |
| `SKB_DATA_DELTA` | `-0xe80` | **TODO verify hardware** (một số target 6.1 dùng −0x1000) |
| `MM_STRUCT_SZ / MM_ORDER` | `0x500 / 3` | slabinfo (BTF sizeof 1216 ≠ slab objsize) |
| `KMALLOC_CGROUP_TYPE / CACHE_TYPES` | `2 / 3` | symbol-gap override default 4 |
| `PIPE_OBJECT_SIZE / OBJS_PER_SLAB` | `0x800 / 16` | gate geometry |
| Delay ladder | A1=25000, **A2=20000**, A3=30000 µs | A2 = điểm chết 2/2 |
| `SLIDE_PSELECT_TIMEOUT_NSEC` | 100 ms | pselect phải tự wake |
| vermagic | `6.6.127-android15-8-abA055FXXUJDZJ1-4k SMP PREEMPT mod_unload modversions aarch64` | cho KernelSU module |

Nguồn đầy đủ: `local-patches\a05-port\patch\offsets.json` (124 keys) +
`targets\a05m-A055FXXUJDZJ1\target.h` (validate 107/107).

---

## 5. Hướng phát triển (roadmap đề xuất)

### Phase A — Oracle deterministic (ưu tiên cao nhất)

Mục tiêu: chuyển hit stochastic → **deterministic** và hết mù dump.

1. **Xử lý cái chết ở pha consume** (2/2 ở attempt 2, delay=20000):
   - Thử đổi bậc delay (bỏ/tăng delay ngắn nhất, tăng heap-quiet slack);
   - Theo dõi `clone_controlled_leak_child` (R-state, ~170 threads futex)
     xem có liên quan không;
   - Nếu chết vẫn-random: snapshot `/proc` dày hơn ở moment chết
     (SNAP 8 s quá thưa — chỉ bắt được qua heartbeat/console).
2. **Làm sống read path**: slot-2 `misc_fops` redirect chưa run nào đi qua
   được ⇒ sửa pha consume trước, rồi xác nhận `misc_fops_val == fake_fops`
   + `selftest_n=8`; hoặc dùng **FRESH branch** như ghi-chu §4.9 gợi ý.
3. **Phân định write-miss vs miss-xác-suất** cho idx 9/12/15 khi dump hết
   mù; chạy sweep quy mô lớn (N attempt × idx) để **ước lượng xác suất hit
   theo idx** → chọn `SLIDE_GATE_OBJECT_INDEX` mặc định tối ưu thay vì
   để mặc định 1.
4. Dimensions chưa test (ghi-chu §6): scan `SLIDE_P0_OFFSET ≠ 0`, tuning
   `SLIDE_PHYSICAL_SLOT_DELAYS_USEC`, diff write-path 6.6.127 vs
   6.6.102/6.6.46.

### Phase B — Endgame (root)

5. Bật `APP_FOPS_ORACLE_DIAG_ONLY` **off → production**; hoàn thiện
   physrw (`read_ok`/`write_ok`) qua `P0_PHYS_OFFSET`/`P0_KERNEL_PHYS_LOAD`.
6. Endgame: patch `cred`, lật `selinux_enforcing`, hoặc user-mode helper
   (`cve-2026-43499-root` đã build sẵn 26,896 B).
7. Xử lý **KDP / DEFEX** của Samsung; nghiên cứu daemon `g4d`/`g4sh` từ các
   port trước để duy trì root shell.
8. Verify trên hardware: `SKB_DATA_DELTA`, `VMEMMAP_START`.

### Phase C — Đóng gói & lan truyền

9. Đóng gói **KernelSU module** (vermagic ở §4).
10. Thêm profile **`a05m-A055FXXUJDZJ1`** vào support feed của
    Root-My-Galaxy-Payloads (quy ước `<platform-codename>-<PDA build>`);
    verify `APP_RELEASE_SIZE=131072` (gate) vs 104128 (ghi-chu-12-11) —
    còn bất đồng, cần làm rõ trước khi đóng gói feed.
11. Viết doc target theo mẫu `docs\SM-A366W-*.md` + ảnh chụp chứng
    minh (KernelSU / RootMyGalaxy) như các target khác.

### D. Việc bảo trì / rủi ro

- **Firmware KDZK1 đã ra** (mới hơn JDZJ1) — nếu máy update thì toàn bộ
  offset phải extract lại (nguyên tắc "do not reuse values"); cân nhắc
  port song song hoặc chờ.
- Sweep dài (run31 ~25 phút, nhiều boot chết phải recover) → giữ
  heartbeat + watcher chạy kèm; sạc pin / theo dõi nhiệt.
- Backup `F:\ghostlock-research\` định kỳ (zip 310 MB ở `F:\ghostlock-research.zip`
  là bản lưu gọn, đã bỏ file >50 MB và NDK/pyenv/firmware).

---

## 6. Bản đồ dữ liệu (lấy gì ở đâu)

| Cần gì | Ở đâu |
|---|---|
| Kế hoạch gốc, lý thuyết lỗ hổng, quy tắc không-fork | `docs\ke-hoach-ghostlock-a05.md` |
| Nhật ký 11/12 (môi trường, extraction, offsets, build) | `docs\ghi-chu-tien-trinh-2026-12-11.md` |
| Nhật ký 14/12 (run14–31, sweep, giả thuyết, hạ tầng debug) | `docs\ghi-chu-tien-trinh-2026-12-14.md` |
| Offsets đầy đủ (124 keys) + provenance | `local-patches\a05-port\patch\offsets.json` |
| Constants của A05 (đã validate 107/107) | `local-patches\a05-port\src\targets\a05m-A055FXXUJDZJ1\target.h` |
| Fingerprint P0 (32 slide × 8 qwords) | `...\targets\a05m-A055FXXUJDZJ1\p0_fingerprint.h` |
| Overlay code đã sửa (slot-2 DIAG wiring, gate-index env) | `local-patches\a05-port\src\{util.c, slide_app.c}` |
| Payload đang chạy trên máy | `artifacts\a05m-A055FXXUJDZJ1\cve-2026-43499-app.so` |
| Kernel đã reconstruct + symbols | `build\extract-JDZJ1\{vmlinux.elf, vmlinux.nm, vmlinux-btf.*}` |
| Disasm (sched/PI/rb_erase) | `build\extract-JDZJ1\run24-disasm\` (trừ `full.txt` 327 MB trong bản full) |
| Pipeline build/push/run/sweep | `build\extract-JDZJ1\{rebuild_and_copy.sh, build_a05.sh, run_a05.ps1, sweep_gate_index.ps1, heartbeat.sh, capture-stalls.sh, watch_stall.ps1}` |
| Console/log từng run (authoritative) | `logs\run*-console.txt`, `run*-idx*-console.txt`, `run*-logcat.txt` |
| Firmware gốc để khôi phục | `firmware\A05\SM-A055F\A055FXXUJDZJ1_XXV.zip` (6.32 GB — ngoài zip gọn) |
| Repo tham khảo (read-only) | `repos\{CyberMeowfia, Root-My-Galaxy-Payloads, vmlinux-to-elf}` |
| Pipeline port 9 bước chuẩn | `build\a05-build\docs\PORTING.md` + `README.md` |

---

## 7. Kết luận một dòng

> **Nền tảng đã xong** (firmware → offsets → target.h → build → chạy trên
> máy), **write primitive đã chứng minh HIT** (11/16 ring, stochastic),
> việc còn lại là **làm deterministic oracle** (sửa chết-attempt-2, làm
> sống slot-2/FRESH để hết mù dump) → **endgame root** → **đóng gói
> KernelSU module + feed profile `a05m-A055FXXUJDZJ1`**.

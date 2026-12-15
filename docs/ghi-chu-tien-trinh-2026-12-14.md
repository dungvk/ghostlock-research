# Ghi chú tiến trình — GhostLock (CVE-2026-43499) trên Galaxy A05, phần 2

> Ngày: 14/12/2026 · Người thực hiện: OpenCode agent
> Tiếp nối `docs\ghi-chu-tien-trinh-2026-12-11.md` (môi trường, extract
> kernel, target.h, build). Phần này: giải mã run14–20, tìm nguyên nhân
> `gate=0`, và run21 (self-test + gate-index sweep).
>
> Mọi sửa code chỉ trong `local-patches\a05-port\` (repos read-only).
> Runner chính thức: `build\extract-JDZJ1\run_a05.ps1`. Build:
> `rebuild_and_copy.sh` (WSL2 + NDK r27c). Device `a05.so` =
> `artifacts\a05m-A055FXXUJDZJ1\cve-2026-43499-app.so` (non-release).

## 0. Tóm tắt trạng thái (đầu phiên 14/12)

- [x] fops/cfi oracle chạy được đến bước **step 4 fail**
      (`cfi misc_fops mismatch ret=0`).
- [x] Physrw chưa xong: `read_ok=0 write_ok=0`.
- [ ] KernelSU module chưa đóng gói.
- Nguyên nhân nghi vấn chính được thu hẹp qua run14–21 (xem §3–§5).
- [~] **Run22–26 (phiên này):** gate-index sweep idx 0–6 xong (§4.3; idx
      5/6 = clean hit `1/0` pipe=20/37, idx 0–4 = miss ⇒ H2 ring-hole);
      slot-2 `misc_fops` redirect nối vào DIAG (§4.4); disasm đường sched/PI
      (§4.5, `max_lock_depth=1024`); device reboot/drop intermittent đang cắt
      sweep idx 7–15 (§4.6).
- [~] **Run27 (đang chạy):** nguyên nhân reboot đã định danh = Samsung
      **scheduled-reboot / AutoRebootService** (reboot cả khi idle, §4.6) ⇒
      boot `d0d7a8e9` ổn định, re-sweep idx 7–15 kèm watcher `/proc` stacks
      (treo thật vs reboot cut); `run_a05.ps1` thêm `IdleTimeoutSec=180`
      (treo im lặng block vòng `Read()` vĩnh viễn, timeout cũ chỉ check khi
      có ký tự đến).
- [x] **Run29–31 (chiều 14/12):** verdict chết = **run-induced** (idle
      controls, §4.7 — chết trong pha write-child, không phải scheduled
      reboot). Guard `SLIDE_SKIP_MISC_FOPS_SLOT=1` bỏ slot-2 → **run31 sweep
      ĐẦY ĐỦ idx0..15: 11/16 HIT, 3 miss×4, 2 chết attempt-2** (§4.9) —
      **H2 ring-hole bị bác mạnh**: cùng idx đảo chiều giữa các run ⇒ hit
      là stochastic theo attempt/boot. Dump còn mù `n=0` (cần slot-2 sống
      hoặc FRESH branch). Logging recap: §4.8.

## 1. Run env chuẩn (run17–21)

| Biến | Giá trị | Ghi chú |
|---|---|---|
| `SLIDE_P0_OFFSET` | `0` | forced slide = 0 (`slide forced p0 offset=00000000`). |
| `EXPLOIT_ATTEMPTS` | `4` | chỉ điều khiển **slide detection**; fops oracle là `for attempt<=1` (main.c:628) × `SLIDE_FOPS_ROUNDS`. |
| `SLIDE_FOPS_ROUNDS` | `2` | mỗi attempt = process mới, oracle pipe + FOPS page mới. |
| `SLIDE_GATE_OBJECT_INDEX` | `0..15` (run21) | ring mục tiêu của gate write; mặc định `1`. |

Log device chia sẻ `/data/local/tmp/a05-jdzj1.log` (O_TRUNC, xen kẽ) ⇒
phải kill orphan adb/payload trước mỗi run; đọc log qua PowerShell
`ReadAllText` + strip ANSI. Piping `wsl … | head` từ PowerShell lỗi
(`head` không phải cmdlet) ⇒ redirect trong script hoặc `wsl bash -c "cat"`.

## 2. Giải mã run14–20

### 2.1 Run14 (production, precedent gate-hit) — `logs\a05-run14-console.txt`

| Dòng | Nội dung | Ý nghĩa |
|---|---|---|
| 41–44 | `p0 physical write status=0 ok=1` → `p0 gate marker pipe=143 offset=0` → `p0 pipe gate hits=1 changed=0` | **Gate HIT thật**: rb-erase write landed, pipe 143 thấy marker. |
| 72–73 | `p0 fingerprint pipe=143 best=8 second=0 slide=00000000`, `changed=1` | Fingerprint đọc lại qua pipe 143 ⇒ write landed + read path hoạt động ở run này. |
| 161–306 | `p0 physical write status=256 ok=0` ×6 | **FOPS stage fail ×6** (`ret=0`, `window=0`). |

- SLIDE mm base `ffffff8169760000` (obj 18); pipe oracle base
  `ffffff800ab78000`.
- ⇒ **Run14 chứng minh ring #idx CÓ THỂ là reclaim ring** (layout may
  mắn). Đây là precedent để đối chiếu với run19/20 (xem §3.5).

### 2.2 Run18 (per-attempt decode) — `logs\run18-console.txt`

| Mục | Giá trị |
|---|---|
| FOPS page base | `ffffff8082140000` (obj 5) |
| Production slot 0 | parent=`ffffff8082141180`, target=`ffffff800201c540` (= `data_addr(ASHMEM_MISC_FOPS)`) |
| Arm | `fire_usec=30000` |
| pselect | `ret=66`, elapsed ≈ 26.3 ms, `window=1`, `ok=1` |
| Readback before/after | `n=0` |
| Kết cục | `cfi misc_fops mismatch ret=0 … read=0 want=ffffff8082141180` → **step 4 fail** |
| Physrw | `read_ok=0 write_ok=0` |

### 2.3 Run19/20 (DIAG) — `logs\run19-device-log.txt`, `logs\run20-console.txt`

- Mọi attempt: `window=1`, `gate hits=0 changed=0`,
  `fops-oracle-diag triggered=1 gate=0 restored=0 … stopping before misc_fops`.
- **Run20 (`margin=40000`) loại trừ giả thuyết wake-timing/margin.**

## 3. Phát hiện then chốt

### 3.1 `ret=0` / `window=1` / `rc=1` KHÔNG chứng minh write landed

`slide_stack_write_window = ret > 0 && sched_ok > 0` (slide_app.c:1361)
chỉ là **điều kiện** của cửa sổ pselect, không phải bằng chứng từ ghi đã
đặt vào đúng word. Run18 `window=1 ok=1` nhưng readback vẫn `n=0`.

### 3.2 Read path = ashmem-fd ARW — nghi phạm H4 (đã disasm xác nhận)

Mọi `SLIDE_FOPS_READBACK` trên a05 đều `n=0`. Nguyên nhân ở mức lệnh
(`ashmem_read_iter` @ `0xc7abc4`, disasm run21-readpath6):

```
ldr  x8, [asma, #0x128]   ; asma->size
cbz  x8, -> EOF           ; size==0 => return 0  (+0x8c)
cbz  x9, [asma, #0x120]  ; asma->file
     -> return -9 (file==NULL)
else vfs_iter_read(asma->file, ...)
```

fd mới (`size=0`, `file=NULL`) ⇒ `ashmem_fops` **luôn** trả `n=0`. Read
chỉ chạy (`n=8`) khi `fd->f_op = fake_fops` (→ `configfs_read_iter`).

### 3.3 `ashmem_misc.fops` geometry + `misc_open`

- `ashmem_misc` @ image `0x1f9c530`; `ASHMEM_MISC_FOPS_OFF = 0x1f9c540`
  = trường `.fops` (offset `0x10` trong `struct miscdevice`).
- `misc_open` @ `0x8c21d4`: duyệt misc list, khớp minor, gán
  `file->f_op = misc->fops`. ⇒ **fd mới chỉ nhận `fake_fops` nếu production
  write (`ashmem_misc.fops := fake_fops`) landed TRƯỚC khi open.**

### 3.4 DIAG-mode read-path caveat (quyết định giải thích `n=0`)

FOPS-DIAG bank (`APP_FOPS_ORACLE_DIAG_ONLY`) chỉ chứa **GATE**
(→ pipebuf ring slot) + **PROBE** (→ target 0). Write `misc_fops`
(`parents[0]=fake_fops, targets[0]=data_addr(ASHMEM_MISC_FOPS)`) nằm ở
nhánh `#else` production (util.c:1756-1758). ⇒ **Tại thời điểm dump trong
DIAG, `ashmem_misc.fops` CHƯA được redirect** ⇒ fd dump có
`f_op = ashmem_fops` ⇒ **mọi ARW read trả `n=0` by construction.**

### 3.5 Reconcile run14 vs run19/20

- Run14 `gate hits=1 pipe=143` ⇒ ring **#idx mà run14 dùng** là reclaim
  ring (layout may).
- Run19/20 `idx=1` ⇒ `gate hits=0`. Ring #1 của slab leak có thể là
  **freed-drain slot / lỗ hổng trống** ⇒ write landed nhưng không pipe
  reclaim nào đọc thấy (`changed=0`).
- ⇒ `gate=0` **không** automatically = write miss; cần phân biệt
  "write miss" vs "ring không thuộc reclaim set" (H2). Run21 làm rõ (§4).

### 3.6 Write primitive + ring geometry (đã pin)

- Write primitive: `*(target+0) = parent` (rb-erase ghi parent vào
  `__rb_parent_color` của child); word bị ghi đè thành
  `pipe_buffer[0].page`, redirect pipe read tới payload page (marker).
- `PIPE_OBJECT_SIZE = 0x800`, `PIPE_OBJS_PER_SLAB = 16`,
  `P0_ORACLE_GATE_OBJECT_INDEX = 1` ⇒ gate target =
  `pipebuf_page_base + 0x800` = ring #1. `PIPE_DRAIN = PIPE_RECLAIM = 240`.
- KernelSnitch leak = một mm_struct (futex-hash collision);
  `base = leaked & ~(ORDER3_SIZE-1)` = order-3 slab head.
- `pipe_reclaim_cache_gate` (pipe.c:396-465) re-base
  `pipebuf_page_base` nhưng **chỉ chạy từ `install_pipe_physrw`** — DIAG
  không gọi.

### 3.7 Các giả thuyết đã loại

- **H3 (generic-word interference):** LOCK `0x2210` / W0 `0x2350` /
  FOPS `0x2000` / SCRATCH `0x3000` / RIGHT `0x4440` / LEFT `0x5550` /
  FAKE_TASK `0x3200` **không** chồng bank slots. ✓ loại.
- `SLIDE_PSELECT_WORD_SHIFT = 0` cho a05 (disasm, ghi-chu-12-11 §3c.2).
- `APP_PRODUCTION_STACK_PI_RIGHT_ONLY` loại (gated bởi
  `APP_REQUIRE_FRESH_P0_SESSION`, a05 không define).
- a05 fd-set word geometry khớp các precedent thành công ⇒ failure không
  phải do word-geometry.
- `reclaim=legacy` chỉ là nhãn default (util.c:549).
- **q4q precedent:** `.read` slot sai ⇒ đúng triệu chứng
  `cfi misc_fops mismatch ret=0 read=0`. a05 (6.6.x) wiring đúng:
  `FOPS_READ_ITER_OFF = 0x20 = text_addr(CONFIGFS_READ_ITER)`,
  `.read` slot = 0. ⇒ a05 không lặp lỗi q4q.

## 4. Run21–26 — self-test, gate-index sweep, slot-2 redirect, disasm sched/PI

### 4.1 Thay đổi code (run21)

- `target.h:131-142`: `extern int slide_gate_object_index;` +
  `#define P0_ORACLE_GATE_OBJECT_INDEX slide_gate_object_index`.
- `slide_app.c:2420-2432`: `int slide_gate_object_index = 1;` +
  constructor đọc env `SLIDE_GATE_OBJECT_INDEX` (range `0..15`).
- `slide_app.c` non-FRESH `app_trigger_fops_oracle_slot`: sau
  `slide_trigger_physical_slot(slot)`, dưới `SLIDE_ROUTE_TRACE`, in
  `SLIDE_GATE_DUMP` (đọc gate-target word qua `open_ashmem_device()` +
  `kernel_read_data`) và `SLIDE_GATE_SELFTEST` (đọc word tự kiểm tra).

### 4.2 Self-test — read path CHẾT trong DIAG (đã xác nhận)

Self-test đọc `data_addr(ASHMEM_FOPS) + FOPS_READ_ITER_OFF` (word
`.read_iter` của `ashmem_fops` thật = `ashmem_read_iter`, luôn khác 0,
độc lập exploit) để phân biệt "read path hỏng" vs "write miss".

Kết quả run21-probe (idx=1, 4 attempts): **`selftest_n=0`** cả 4 attempts,
`misc_fops_n=0`. Word tự kiểm tra (known-nonzero) vẫn trả 0 byte ⇒
**read path trả EOF**, không phải "word = 0". Khớp §3.2/§3.4: fd dump có
`f_op = ashmem_fops` (DIAG không redirect `ashmem_misc.fops`) ⇒
`ashmem_read_iter` EOF vì `asma->size==0`. ⇒ Cột `landed` của dump **mù**
trong DIAG; bằng chứng gate đáng tin đến từ **pipe reads**
(`verify_p0_pipe_oracle_gate`, pipe.c:1082) chứ không phải ashmem fd.

### 4.3 Gate-index sweep (`SLIDE_GATE_OBJECT_INDEX=0..15`)

Helper: `build\extract-JDZJ1\sweep_gate_index.ps1` (chạy `run_a05.ps1` cho
từng idx, grep `p0 pipe gate hits` + `SLIDE_GATE_DUMP` + selftest).
Tổng hợp: `build\extract-JDZJ1\summarize_run21_sweep.ps1`.
- **Nâng cấp sweep script (sau run29)**: thêm `-NamePrefix` (đặt tên
  `run<N>-idx<k>`), `adb wait-for-device` trước mỗi idx (tránh chạy giữa reboot
  → console 60 B garbage), và **retry 1 lần** nếu console < 500 B.
- **run30** = sweep idx7..15 với `SLIDE_SKIP_MISC_FOPS_SLOT=1` (fallback đã
  build): bỏ trigger slot-2 để sweep tiếp; metric `p0 pipe gate hits=`
  không cần slot-2.
- **Bài học stale-binary (run30 lần đầu)**: lần launch đầu của run30 chạy
  binary CŨ trên device — `rebuild_and_copy.sh` chỉ `cp` vào `artifacts/`
  (PC), không có `adb push`; console vẫn hiện `SLIDE_SLOT_TRIG slot=2` và
  không có dòng `misc-fops-slot skip=` ⇒ guard chưa từng chạy ⇒ chết tại
  consume-sched như cũ. Fix: sweep script giờ tự `adb wait-for-device` +
  `adb push artifacts\...\cve-2026-43499-app.so → /data/local/tmp/a05.so` +
  verify `strings | grep -c misc-fops-slot` trước khi sweep.

> Console `logs\run21-idx<k>-console.txt` là nguồn **authoritative**.
> Notes cũ ở đây từng ghi idx=0 attempt 4 = `1/0` — **stale**: console cuối
> của idx=0 shows `0/0` cả 4 attempts. Đã đối chiếu lại toàn bộ (grep
> `p0 pipe gate hits=`) dưới đây.

**Kết quả idx 0–6 (run21; mỗi attempt = process mới, 240 pipes,
`SLIDE_P0_OFFSET=0 EXPLOIT_ATTEMPTS=4 SLIDE_FOPS_ROUNDS=2`):**

| idx | `gate hits/changed` theo attempt | marker pipe | verdict |
|---|---|---|---|
| 0 | `0/0; 0/0; 0/0; 0/0` | — | miss ×4 |
| 1 | `0/0; 0/0; 0/0; 0/0` | — | miss ×4 (mặc định) |
| 2 | `0/0; 0/0; 0/0; 0/0` | — | miss ×4 |
| 3 | `0/0; 0/0; 0/0; 0/0` | — | miss ×4 |
| 4 | `0/0; 0/0; 0/0; 0/0` | — | miss ×4 |
| 5 | **`1/0`** (attempt 1) | 20 | **clean hit**; round-2 `diag gate=1 restored=1` rồi `p0 oracle state dirty or uncertain; refusing unsafe retry` |
| 6 | `0/0; 0/0; **1/0**` (attempt 3) | 37 | **clean hit**; log cụt giữa round-2 |
| 7..15 | *(run30 partial; run31 full re-run đang chạy)* | | run26/27/28/28b/29 chết trong pha slot-2 (§4.7). run30 (skip=1): idx7 chết trên boot bẩn (pipe-prep `sk_buff page leak failed` ×3); **idx8 `0/0`×4; idx9 `1/0` clean hit; idx10 `0/0`×4; idx11 `0/0`×4**; idx12+ bị kill khi relaunch run31. **run31 (binary mới, §4.9) idx7–15: idx7 HIT@2, idx8 HIT@1, idx9 miss×4, idx10 HIT@2, idx11 HIT@4, idx12 miss×4, idx13 chết attempt 2, idx14 HIT@3, idx15 miss×4** — dump vẫn `n=0 landed=0` (đúng thiết kế khi skip slot-2, read path còn mù). |

**Decode semantics (pipe.c:1082 `verify_p0_pipe_oracle_gate`):** `hits` =
số pipe có page chứa marker `"RMG-P0-ORACLE-GATE"` (write landed **và**
ring thuộc reclaim set); `changed` = page bị sửa mà không có marker.
`1/0` = clean hit (return 1). `0/0` = miss **hoặc** ring-hole — không phân
biệt được khi dump còn mù (read path chưa redirect; xem §4.4).

**Kết luận một phần (run21):** idx **5** và **6** là reclaim ring thật (clean hit,
pipe=20/37) ⇒ cơ chế gate write hoạt động và **một số ring #idx CÓ** nằm
trong reclaim pipe set. idx 0–4 miss hết ⇒ với chúng, `0/0` nhiều khả năng
là **ring-hole** (H2): write landed nhưng không pipe reclaim nào sở hữu
ring đó. Run14 (pipe=143) + idx5/6 củng cố: ring có phải reclaim ring hay
không phụ thuộc **layout slab**, không phải write-miss hệ thống. Cần idx
7..15 + read path (§4.4) để phân biệt dứt điểm write-miss vs ring-hole.

> ⚠️ **Cập nhật run31 (§4.9):** kết luận "idx0–4 = ring-hole" bị dè dặt lại
> — trên binary mới idx0/4 cũng HIT (attempt 3). Hit mang tính **stochastic
> theo attempt**, không phải thuộc tính cố định của idx.

### 4.4 Slot-2 (`misc_fops` redirect) — run23

Mục đích: làm **read path** của gate dump sống lại (hết mù `n=0` ở §4.2)
bằng cách redirect `ashmem_misc.fops := fake_fops` **trước** khi dump mở
fd, để fd dump nhận `f_op = fake_fops` (→ `configfs_read_iter`).

- Wiring: `P0_ORACLE_MISC_FOPS_SLOT = P0_ORACLE_GATE_RESTORE_SLOT`
  (`target.h:141`). Nhánh DIAG trong `util.c` (~1736-1744, 1906-1908) nối
  redirect vào **slot 2** (slot DIAG trống).
- Trigger: `slide_app.c:2664` trong `app_trigger_fops_oracle_slot` —
  `slide_trigger_physical_slot(P0_ORACLE_MISC_FOPS_SLOT)` chạy **trước**
  `SLIDE_GATE_DUMP`, nên fd dump (`open_ashmem_device()`) pick up
  `fake_fops`.
- Selftest (`SLIDE_GATE_SELFTEST`): đọc word `.read_iter` của `ashmem_fops`
  thật (known-nonzero) + `misc_fops_val`. Nếu `misc_fops_val == fake_fops`
  ⇒ redirect landed, read path sống (`n=8`); nếu redirect trượt (rb-erase
  stochastic như gate miss) ⇒ fd vẫn `ashmem_fops`, mọi read EOF `n=0`.
- Run23: `run23b`/`run23d` hoàn tất; `run23c`/`run23e`/`run23f` dừng tại
  `SLIDE_SLOT_TRIG slot=2` → `consume-sched-enter` (xem §4.6).
- **Hiểu lại run23b/d (run27):** b/d "hoàn tất" chỉ vì **binary cũ không fire
  slot-2** — console của b/d không có dòng `SLIDE_SLOT_TRIG` nào (chỉ còn
  trigger phase scan). Mọi run fire slot-2 thật (23c/e/f, 26, 27, 28) đều
  dừng đúng tại `consume-sched-enter` ⇒ **chưa run nào trong history đi qua
  được điểm đó**. b/d không chứng minh được slot-2 có thể hoàn tất.

### 4.5 Disasm đường sched/PI — run24/25/26 (vmlinux.elf)

Chỗ slot-2 child dừng: in `SLIDE_ROUTE_TRACE consume-sched-enter`
(`slide_app.c:1957`) rồi gọi `sched_setattr_tid` (`util.c:611`,
`attr.sched_policy = SCHED_BATCH`) — **không** có `consume-sched-return`.
Writer thread cũng không in `pselect-return` ⇒ pselect6 không được wake.

Symbol/đoạn disasm đã gom (`build\extract-JDZJ1\run24-disasm\`):

| Hàm / hằng | Address | Ghi chú |
|---|---|---|
| `rb_erase` | `0xffffffc081015f40` | write primitive |
| `rb_erase_cached` | `0xffffffc080121f34` | |
| `__rb_erase_color` | `0xffffffc081015bd0` | |
| `rt_mutex_adjust_prio_chain` | `0xffffffc08103a8f4` | callers: `rt_mutex_adjust_pi`, `task_blocks_on_rt_mutex`, `remove_waiter` |
| `rt_mutex_setprio` | `0xffffffc0800ed4cc` | |
| `rt_mutex_adjust_pi` | `0xffffffc08103a754` | |
| `max_lock_depth` | `0xffffffc081e55900` | giá trị **1024** (`0x400`); guard `[x8,#0x900]` |
| `"Maximum lock depth %d reached task: %s (%d)"` | `0xffffffc0815cec73` | printk khi chạm depth |

⇒ PI chain bị **bound bởi `max_lock_depth=1024`**: một cycle trong chain
sẽ warn + return, không treo vô hạn. Nên stall (nếu thật) nghiêng về
**rq-lock/PI contention** hoặc **device reboot** hơn là bước đi chain vô hạn.

### 4.6 Device reboot vs "hang" — run26

- `run21-idx7` (run26) kết thúc đúng tại `consume-sched-enter` rồi
  `adb devices` trống; device **uptime reset về 0**, `bootreason=reboot`
  (clean, pstore/ramoops trống) ⇒ đoạn này bị **reboot** cắt, không phải
  treo chắc chắn.
- Cùng signature với `run23c/e/f` ⇒ nhiều khả năng các "hang" đó cũng là
  reboot cắt adb stream. Device rớt/reboot intermittently (ghi nhận: drop
  ~13:32, boot ~14:18, reboot ~15:35).
- **Nguyên nhân reboot (run26):** logcat bắt được
  `com.samsung.android.sm.scheduled.reboot.autorestart.AutoRebootService` +
  `SHelperLog EXTRA_SCHEDULER_SERVICE_ENTRY_REBOOT` / `onReboot ... scheduler
  service`; bootreason `reboot,shell` ⇒ tính năng **scheduled-reboot /
  auto-restart** của Samsung (Device Care / Modes & Routines
  `com.samsung.android.lool`), không phải binary của ta. Device reboot **cả
  khi idle** (15:44:02, không sweep nào chạy) ⇒ chu kỳ mức device. Boot
  `64db986c` (15:44:12) sống ~248 s rồi reboot tiếp ~15:48:20 (cắt idx7);
  boot `d0d7a8e9` (từ 15:48:19) **ổn định** (uptime >500 s, không reboot lại).
- **Decode flow idx7 (run26, console 67 dòng):** attempt 1/4 làm slot-0 đủ
  (`consume-sched-return tid=21583 ret=0` → `writer-return` → `p0 physical
  write status=0 ok=1`), rồi slot-2 child (pid 21586): `SLIDE_SLOT_TRIG
  slot=2` → PI stage → `writer-enter tid=21587` → `timerfd-arm
  fire_usec=35000` → `pselect-enter tid=21587` → `consume-sched-enter
  tid=21587 nice=1` → **im lặng**.
- **Điểm mấu chốt:** `SLIDE_PSELECT_TIMEOUT_NSEC = 100ms` (target.h:89) ⇒
  `pselect6` của writer phải return sau ~100 ms kể cả khi không fd nào ready
  (`pselect-return` phải xuất hiện). Nó vắng mặt sau ~2 phút ⇒ writer treo
  thật — hoặc phần đuôi console mất theo adb socket khi reboot (device log
  idx7 không pull được; log trên device đã bị run sau truncate). Cần
  `/proc/<tid>/stack` đúng lúc stall → `watch_stall.ps1` +
  `capture-stalls.sh` (run27).
- **run_a05.ps1:** thêm `IdleTimeoutSec=180` — vòng lặp cũ đọc `Read()` từng
  ký tự và block vĩnh viễn khi child im lặng (check `TimeoutSec` 900 s chỉ
  chạy khi CÓ ký tự đến); nay poll `ReadLineAsync`, idle quá thì pkill child
  để sweep chạy idx kế tiếp.
- Việc cần làm (run27): sweep idx 7..15 trên boot ổn định `d0d7a8e9`. Nếu
  idx7 qua được `consume-sched` ⇒ reboot là nguyên nhân; nếu vẫn stall đúng
  chỗ cũ (xem stack capture) ⇒ true hang ⇒ fallback: env skip slot-2 cho
  sweep (gate verify chỉ đọc pipe fd, không phụ thuộc slot-2 — pipe.c:1082).

### 4.7 run27/28 — reboot chain + watcher: "hang" vẫn chưa phân định dứt điểm

- **run27 sweep** (`sweep_gate_index.ps1 -From 7 -To 15`): idx7 chạy được
  (console `run21-idx7-console.txt` 7118 B, kết thúc `consume-sched-enter
  tid=21500`); device reboot 15:59:40 ⇒ idx8–15 chỉ còn console 60 B
  (`adb: no devices/emulators found`) — **garbage, phải chạy lại toàn bộ**.
- **solo1** (`run27-idx7-solo`): chết sau 41 s (16:02:05), console kết thúc
  đúng signature cũ. Boot `368fc6b1` sống ~140 s.
- **solo2** (`run27-idx7-solo2`): chết sau 17 s (16:04:57). Watcher (SnapSec
  =10) chụp SNAP 16:04:53 — bằng chứng quý:
  - ~800 child `sigsuspend` (pid 15768–16582 liên tục) = `clone_child()`
    (`util.c:781`, `pause()`) của `prepare_kernel_page` — mm-holder parked,
    **bình thường**, không phải fork-bomb/leak.
  - main payload (12656) trong `do_wait` (syscall 260 = wait4) — chờ attempt
    child; console đã in `consume-sched-enter`.
  - pselect timeout 100 ms (`target.h:89` = 100000000 ns) ⇒ `pselect-return`
    phải xuất hiện sau ≤100 ms; absence ≥4 s ⇒ hoặc writer treo thật, hoặc
    device chết trước (reboot ~16:04:57, ~4 s sau dòng cuối).
- **Boot chain**: `368fc6b1` (~140 s) → `37b2b6c7` (~152 s) → `27021d3c`
  (~335 s, chết 16:11:31 đúng lúc run28 idx7 tới consume-sched) → `9c577169`.
  Mọi lần: `reboot_reason=3`, bootstat "Canonical boot reason: reboot",
  **không ipanic header** ⇒ reboot software (userspace), không phải panic.
- **run28** (idx7 solo trên `27021d3c`): vẫn chết — console 68 dòng, kết thúc
  `consume-sched-enter tid=22112 nice=1`, device chết ~2 s sau đó. SNAP
  16:11:25 (trước chết): attempt-child 13850 `do_wait`; physical-write child
  17929 **R (running)**; 801 parked. ⇒ lần thứ 6 signature lặp lại.
- **`/proc/TID/stack` = Permission denied** (production build; `adb root` từ
  chối: "cannot run as root in production builds") ⇒ `capture-stalls.sh` v2
  chuyển sang `wchan` + `syscall` + `State` per-thread (đọc được không cần
  root). `pstore/` cũng permission denied ⇒ không có console-ramoops.
- **Trace semantics đã giải** (quan trọng để đọc console):
  - Cả `pselect-enter/return` lẫn `consume-sched-enter/return` đều in
    **waiter tid** (`slide_waiter_tid`), không phải tid hiện hành ⇒ các dòng
    cùng `tid=` không có nghĩa cùng một thread.
  - Waiter thread **chính là writer**: `slide_waiter_thread` (slide_app.c
    :1988) → `slide_pselect_stack_copy()` (:2057) — sau khi unlock PI chain
    (`waiter-unlock-return`) và thấy `owner_acquired` (`writer-enter`).
  - Consumer thread: `consume-sched-enter` rồi
    `sched_setattr_tid(waiter_tid, SCHED_BATCH, nice=(calls%19)+1)`
    (util.c:611) — `nice=1` trong console là `(calls%19)+1` với calls=0.
  - ⇒ "hang" = consumer kẹt trong `sched_setattr` **và/và** writer không
    return từ `pselect6` (timeout 100 ms phải tự wake — nếu writer còn sống).
- **Device log mystery**: sau unclean reboot, log co về 182 B = đúng 3 dòng
  startup đã checkpoint (delayed allocation); phần đuôi mất theo page cache.
  Log device chỉ đáng tin tới mức startup lines — console (adb socket) mới là
  nguồn chính.
- **Nghi phạm reboot**: Device Care `com.samsung.android.lool` có
  `MemoryLowReceiver` (memory-low restart), `DisplayIssueReceiver`,
  `AutoRebootActivity` (scheduled), `RebootAtExternalRequestReceiver`. Idle
  MemAvailable ≈ 2.5 GB / 5.8 GB. run28b chạy kèm **logcat streamer**
  (`logs\run28b-logcat.txt`) để bắt tác nhân reboot live.
- **run28b** (kết quả): idx7 solo trên `9c577169` + logcat streamer
  (`run28b-logcat.txt`, 29.5 MB). Signature thứ 7 lặp lại: console kết thúc
  `consume-sched-enter tid=20479 nice=1`, child exit=255, device mất ~2 s sau
  dòng cuối. Logcat:
  - Stream **cắt giữa heartbeat Light (16:13:51.165)** — không shutdown
    thread, watchdog, ANR, lmkd, panic ⇒ device biến mất tức thì, không phải
    userspace shutdown có log.
  - `SHelperLog EXTRA_SCHEDULER_SERVICE_ENTRY_REBOOT` (16:13:33.680) chỉ là
    routine `LAZY_BOOT_COMPLETE` receiver — không phải trigger.
  - Trước chết: ActivityManager kill cached process + nandswap facebook —
    hoạt động thường; không dấu hiệu memory-pressure.
  - Offline 56 s ⇒ reboot thật; boot mới `a3ec000f`.
- **Đọc console đúng cách (run28b)** — mỗi slot trigger = `SLIDE_SLOT_TRIG
  slot=N` → fork write-child (`slide_app.c:2329`); write-child tạo 3 thread
  waiter/owner/consumer (`:2183/:2244`), main thread của nó `waitpid`. Cycle
  slot-0 hoàn tất trọn vẹn (`pselect-return` → `consume-sched-return` →
  `writer-return` → `p0 physical write status=0 ok=1` → write-child exit).
  Cycle slot-2 dừng ngay sau `pselect-enter` + `consume-sched-enter`:
  **writer không return từ pselect6 dù timeout 100 ms** (device sống ≥2 s
  sau đó; solo2 ≥4 s) ⇒ writer kẹt thật trong pselect6, không phải do reboot
  cắt dòng trace.
- **run28 SNAP anomaly (chưa giải)**: 16:11:25 (2 s trước chết) — attempt-child
  13850 `do_wait` target **17929** (R, single-thread, wchan=0) trong khi console
  nói write-child slot-2 = 22111 ⇒ 17929 là process lạ (không phải write-child,
  không phải mm-holder parked). Nghi `clone_controlled_leak_child`
  (`util.c:907`, `kernelsnitch_find_collisions` busy-scan) hoặc deferred child.
  `capture-stalls.sh` v3 dùng `ps -A -T -o PID,TID,PPID,...` để định danh.
- **Thí nghiệm run29**: `heartbeat.sh` v2 chạy device-side — mỗi giây ghi
  uptime + MemAvailable + `TID:STAT:WCHAN` của mọi thread payload không parked
  vào `/data/local/tmp/heartbeat.log` (append + boot marker, `sync` từng dòng
  ⇒ file sống qua reboot; dòng cuối = moments trước khi máy chết). Kèm logcat
  streamer + watcher v3 SNAP (`ps -A -T`).
- **Idle-control (kết quả)**: boot `a3ec000f` ngồi im **331 s** (16:19:32) —
  vẫn boot cũ, MemAvailable ~3 GB, heartbeat sạch (không thread payload). Các
  boot trước chết ở 133–335 s, tất cả đều **trong lúc có run** ⇒ loại giả thuyết
  "scheduled reboot theo boot-time"; nghiêng về run-induced.
- **Fallback đã build sẵn**: `SLIDE_SKIP_MISC_FOPS_SLOT=1` guard quanh slot-2
  trigger (`slide_app.c:2664`, env-skip; gate verify pipe ở `main.c:537` không
  cần slot-2). Build verified (`strings` thấy `misc-fops-slot skip=`). run29
  chạy không bật skip (so sánh cùng binary với run28/28b); nếu run29 vẫn chết
  tại consume-sched ⇒ run30 bật skip để sweep tiếp.
- **run29** (kết quả): vẫn chết — nhưng **sớm hơn**: console 55 dòng kết thúc
  tại `deadlock-accepted` (giữa PI dance của write-child slot-2, pid=25281,
  waiter=25282, owner=25283) — trước cả `wait-timeout-accepted`/`writer-enter`
  của mọi run trước. Slot-0 vẫn hoàn tất trọn vẹn (`pselect-return ret=41
  elapsed=31196`). ⇒ **kill zone = pha slot-2 write-child, điểm chết biến
  thiên** (deadlock-accepted ↔ consume-sched-enter). Không phải một dòng cụ
  thể — cả pha slot-2.
- **Kết quả từ dropbox** (`dumpsys dropbox`): mỗi boot có `SYSTEM_LAST_KMSG_0_*_KP`
  nhưng nội dung chỉ là kernel log **early boot của boot mới** (đến
  `Boot info: Last boot reason: reboot`) — không giữ được lời cuối của boot
  trước. Các giá trị nhất quán mọi boot: `lk boot reason = 4`,
  `sec_debug.reset_reason=4`, `wtcmdline.rp=19/em_status=3`, cmdline có
  **`softdog.soft_margin=100 softdog.soft_panic=1`**. `dmesg` = Permission
  denied (klogctl). system Watchdog (1480) healthy (`heap 87/99MB`), không
  lmkd/shutdown/thermal line ⇒ lại một lần nữa: cut đột ngột giữa heartbeat,
  nhưng LK ghi "reboot" (software reboot, không panic).
- **Heartbeat timeline (boot a3ec000f, 236 dòng)**: MemAvailable ổn định
  2.8–3.4 GB suốt (không collapse); dòng cuối `422 3034k 20780:R:0` — chết ở
  uptime ~425 s. Bài học comm: `ps` COMM của attempt-child = `cve-2026-43499`
  (15 ký tự, cắt `-root`) **không chứa** `cve43499` (tên prctl của write-child
  `cve43499-run`) ⇒ grep cũ miss; heartbeat v4 + SNAP v4 grep `43499`.
- **Idle-control #2**: boot `77d1bb2f` ngồi im đến uptime ~430 s (vượt chỗ
  a3ec000f chết) — nếu sống ⇒ cái chết 425 s của a3ec000f là run-induced,
  không phải schedule theo thời gian.
- **Idle-control #2 — KẾT QUẢ**: boot `77d1bb2f` **sống ở uptime 434.5 s**
  (16:28:28, cùng boot_id, heartbeat sạch 430/432/433 3354k) — đã vượt điểm
  chết ~422 s của a3ec000f. Combined idle-control #1 (331 s+) ⇒ **kết luận:
  cái chết là run-induced (cửa sổ slot-2), không phải scheduled reboot theo
  uptime**. Mọi boot chết đều trong lúc có run; mọi phút idle đều sống.
  Bằng chứng mạnh nhất: chính `77d1bb2f` sống lúc idle 434 s → idx7 run
  (binary cũ) bắt đầu ~440 s → **chết ở 461 s** (heartbeat cuối: root ở
  `do_wait`, pid 15338) — cùng một boot, chết 27 s sau khi run bắt đầu.
  ⇒ run30 = sweep idx7..15 với `SLIDE_SKIP_MISC_FOPS_SLOT=1` (bỏ slot-2).

### 4.8 Tổng kết logging — đã được gì (chiều 14/12)

**Nguồn log và đóng góp của từng nguồn:**

1. **Console (adb socket) — nguồn authoritative**:
   - 7 signature giống hệt nhau: mọi run bắn slot-2 kết thúc tại
     `consume-sched-enter` (run23c/e/f, 26, 27×2, 28, 28b); run29 chết sớm
     hơn tại `deadlock-accepted` ⇒ **kill zone = pha write-child của slot-2,
     điểm chết biến thiên** (không phải một dòng cụ thể).
   - Decode trọn flow trigger: fork write-child (:2329) + 3 threads
     waiter/owner/consumer (:1988/:2244/:2183); slot-0 hoàn tất trọn vẹn,
     slot-2 treo.
   - pselect timeout 100 ms (`target.h:89`) nhưng writer kẹt ≥2 s ⇒ treo
     thật, không phải mất dòng.
2. **logcat streamer**: cut giữa heartbeat, không shutdown/ANR/lmkd/panic
   ⇒ cut đột ngột, không phải userspace shutdown có chủ đích.
3. **heartbeat.sh v2→v4** (device-side, sống qua reboot — append + boot
   marker + `sync` từng dòng): uptime + MemAvailable + `TID:STAT:WCHAN:COMM`
   mỗi giây.
   - MemAvailable ổn định 2.6–3.4 GB suốt ⇒ loại memory.
   - Moment chết chính xác từng boot; dòng cuối = lời cuối (root ở `do_wait`).
   - Idle-control #1 (331 s) + #2 (434.5 s rồi **chết 27 s sau khi run kế
     tiếp bắt đầu**, uptime 461) ⇒ **chết là run-induced, không phải
     scheduled reboot**.
   - Bắt được **comm-truncation trap**: comm attempt-child = `cve-2026-43499`
     (15 ký tự, cắt `-root`) ⇒ grep `cve43499` miss; fix = grep `43499`
     (heartbeat v4 + SNAP v4 thêm cột COMM).
4. **Watcher SNAP (`ps -A -T`)**: thread dump trong run; 803 thread parked
   sigsuspend; process R-state single-thread (17929 run28 → 27595 run30,
     nghi `clone_controlled_leak_child`, util.c:907).
5. **dropbox `SYSTEM_LAST_KMSG`**: chỉ giữ kernel log early-boot của boot
   mới; LK ghi `reboot reason=4` (software reboot), `softdog.soft_panic=1`,
   không ipanic ⇒ reboot từ userspace, cause vẫn mở.

**Bug hạ tầng tìm ra nhờ log (đã fix):**
- **Stale binary**: `rebuild_and_copy.sh` chỉ `cp` vào `artifacts/`, không
  adb push ⇒ run30 attempt 1 chạy binary cũ (slot-2 vẫn bắn, không có dòng
  `misc-fops-slot skip=`). Fix: sweep script tự `wait-for-device` + push +
  verify `strings | grep -c misc-fops-slot`.
- **Sweep script**: thêm `wait-for-device`/idx, retry console < 500 B
  (garbage), `-NamePrefix`.

**Kết quả sớm run30 (skip=1):**
- idx7: chết trên boot "bẩn" ea3578b7 (boot từng bị kill giữa run) —
  pipe-prep `sk_buff page leak failed` ×3 attempts + attempt 4 chết tại
  consume-sched-enter (hb 168 s).
- idx8: hoàn tất, `0/0` ×4 (dump landed=0 — degrade đúng thiết kế khi
  skip slot-2).
- idx9: hoàn tất — **`1/0` clean hit** (`trig=1 gate=1`).
- idx10: hoàn tất, `0/0` ×4. idx11: hoàn tất, `0/0` ×4.
- idx12+ bị kill khi relaunch **run31**: sweep ĐẦY ĐỦ idx **0..15** trên
  boot sạch `cbfbb9a1`, binary mới + skip=1, `-NamePrefix run31` — một
  dataset nhất quán thay cho ghép run21 (binary cũ, idx0–6) + run30
  (mixed, idx7 chết trên boot bẩn). Kỳ vọng đối chiếu: idx0–4 miss,
  idx5/6 hit (như run21), idx9 hit (như run30).

### 4.9 run31 — re-run đầy đủ idx0..15 (binary mới + skip=1)

**Bối cảnh**: user yêu cầu "chạy lại từ đầu 1 lần xem" ⇒ kill run30 tại
idx12, reboot sạch (`cbfbb9a1`), sweep **idx0..15** trên binary mới
(skip guard verify `strings | grep -c misc-fops-slot` = 1) — một dataset
nhất quán thay cho ghép run21 (binary cũ) + run30 (mixed).

**Kết quả ĐẦY ĐỦ idx0–15 (run31, ~16:42–17:07, sweep xong):**

| idx | run31 `gate hits/changed` | attempt hit | run21 (binary cũ) | run30 (skip=1) |
|---|---|---|---|---|
| 0 | `0/0 ; 0/0 ; **1/0**` | 3 | miss ×4 | — |
| 1 | **`1/0`** | 1 | miss ×4 | — |
| 2 | **`1/0`** | 1 | miss ×4 | — |
| 3 | `0/0` (chết attempt 2, write `status=256 ok=0`) | — | miss ×4 | — |
| 4 | `0/0 ; 0/0 ; **1/0**` | 3 | miss ×4 | — |
| 5 | `0/0 ; 0/0 ; **1/0**` | 3 | **`1/0`** | — |
| 6 | `0/0 ; 0/0 ; **1/0**` | 3 | **`1/0`** | — |
| 7 | `0/0 ; **1/0**` | 2 | — | chết (boot bẩn) |
| 8 | **`1/0`** | 1 | — | miss ×4 |
| 9 | `0/0 ; 0/0 ; 0/0 ; 0/0` | — | — | **`1/0`** |
| 10 | `0/0 ; **1/0**` | 2 | — | miss ×4 |
| 11 | `0/0 ; 0/0 ; 0/0 ; **1/0**` | 4 | — | miss ×4 |
| 12 | `0/0 ; 0/0 ; 0/0 ; 0/0` | — | — | — |
| 13 | `0/0` (chết attempt 2) | — | — | — |
| 14 | `0/0 ; 0/0 ; **1/0**` | 3 | — | — |
| 15 | `0/0 ; 0/0 ; 0/0 ; 0/0` | — | — | — |

**Tổng: 11 HIT (0,1,2,4,5,6,7,8,10,11,14) · 3 MISS ×4 (9,12,15) · 2 chết
giữa chừng (3,13 — cả hai chết ở attempt 2).**

**Phát hiện 1 (mạnh sau khi đủ data) — hit là stochastic, H2 ring-hole gần
như bị bác:**
- Cùng một idx **đảo chiều giữa các run**: idx8 run30 miss×4 → run31
  HIT@1; idx9 run30 HIT → run31 miss×4; idx10 run30 miss → run31 HIT@2;
  idx11 run30 miss → run31 HIT@4; idx0/idx4 run21 miss×4 → run31 HIT@3.
- 11/16 idx hit ⇒ gần như MỌI ring #idx đều CÓ THỂ là reclaim ring —
  `0/0` = miss xác suất, không phải "ring-hole" cố định. Hit phụ thuộc
  layout slab của **từng attempt** (process mới, pid mới) và **từng boot**.
- Attempt hit rải đều 1/2/3/4 (idx11 hit attempt cuối) ⇒ KHÔNG có pattern
  attempt-number (ghi chú giữa chừng "idx0/4/5/6 đều hit attempt 3" chỉ là
  trùng hợp trong nhóm idx0–6).
- Clean hit ⇒ `p0 oracle state dirty or uncertain; refusing unsafe retry`
  ⇒ run dừng ngay attempt hit (console 8–9 KB vs 19–20 KB khi đủ attempts).
- idx 9/12/15 miss ×4: hoặc ring xác suất thấp, hoặc xấu số 4 attempt —
  chưa phân biệt được khi dump còn mù (read path cần slot-2).

**Phát hiện 2 — chết vẫn xảy ra với skip=1; cả 2 lần chết đều ở attempt 2:**
- idx3 attempt 2: `p0 physical write status=256 ok=0` + chết tại
  `consume-sched-enter` slot-0 (tid=1440, sau `deadlock-accepted` ×2).
- idx13 attempt 2: chết ngay sau `SLOT_TRIG slot=0`.
- Attempt 2 = `delay=20000` — **delay ngắn nhất** (A1=25000, A3=30000).
  Nghi: delay ngắn ⇒ ít heap-quiet slack ⇒ reclaim aggressive hơn ⇒ chết
  dễ hơn. 2/2 lần chết đều ở attempt 2 — pattern đáng chú ý, cần đối
  chiếu (đổi delay ladder).
- idx7 (resume): consume slot-0 VÀ slot-1 đều `return ret=0` (sống) cả
  2 attempt ⇒ pha consume không luôn chết — stochastic.
- Decode: `SLIDE_SKIP_MISC_FOPS_SLOT=1` skip **toàn bộ** trigger slot-2
  (`slide_app.c:2677-2679`: `if (!skip) slide_trigger_physical_slot(...)`),
  nên kill-zone cũ "slot-2" biến mất → cái chết chuyển sang slot-0/slot-1.
  ⇒ Kill zone đúng hơn = **write-child consume phase nói chung**, stochastic
  theo attempt — slot nào đang chạy thì chết ở đó.

**Phát hiện 3 — dump vẫn mù đúng thiết kế:** mọi `SLIDE_GATE_DUMP`
`n=0 val=0 landed=0` + `selftest_n=0` (skip=1 ⇒ không redirect slot-2 ⇒
read path EOF). Metric quyết định của sweep = `p0 pipe gate hits=` (độc
lập với dump). Muốn hết mù cần slot-2 sống — hoặc FRESH branch.

**Boot chain run31** ( watcher `run31b-watch.txt` ghi được 3 boot cuối):
`cbfbb9a1` (idx0–3, chết ~16:45:48) → boot không heartbeat (idx4–6) →
`41b83b2e` (idx7–13, chết ~17:00:30 khi idx13 attempt 2) → `9f2ec06d`
(idx14, chết ~17:03:44 ngay giữa idx14→idx15) → `459aa20c` (idx15 +
**idle 44+ phút không chết** — khớp verdict run-induced §4.7). Sweep tự
recover qua `wait-for-device` cả 4 lần chết — không mất idx nào. Orphan
payload 4148/4161 (retry idx7 bị kill giữa chừng) đã kill trước resume.

**Watcher SNAP (24 captures, 16:54–17:47) — định danh R-state mystery:**
- Process tree trong run: supervisor (`nanosleep`) → attempt-child
  (`pipe_read`) → write-child (`do_wait`) → **leak-child** (PID 9111,
  PPID=write-child, R-state + ~170 threads `futex_wait_queue`) — chính là
  process R-state đơn-dòng từng thấy ở run28/30 (17929/27595), nay bắt
  được cả họ: `clone_controlled_leak_child` (sk_buff reclaim).
- STAT toàn cục: S=29065 / R=13 — gần như toàn sleep; WCHAN:
  `futex_wait_queue` 23094 (77%), `sigsuspend` 5882 (parked), nanosleep 75.
- 8s SNAP interval quá thưa để bắt moment chết — cái chết vẫn chỉ thấy
  qua console flush + heartbeat, không thấy trong SNAP.

## 5. Tổng hợp giả thuyết (cập nhật sau sweep)



| Giả thuyết | Nội dung | Trạng thái |
|---|---|---|
| **H2** | Ring #idx của slab leak có thể là freed-drain slot / lỗ trống ⇒ write landed nhưng không pipe reclaim nào thấy. Run14 pipe-143 chứng minh ring CÓ THỂ là reclaim ring. | **Bác bỏ mạnh (run31 §4.9)**: 11/16 idx HIT; cùng idx **đảo chiều giữa các run** (idx8 run30 miss→run31 HIT; idx9 HIT→miss; idx10/11 miss→HIT; idx0/4 run21 miss→run31 HIT) ⇒ `0/0` là miss **xác suất** theo attempt/boot, không phải ring-hole cố định. idx 9/12/15 miss×4 chưa phân biệt được (cần read path hết mù). |
| **H4** | Read path (ashmem-fd ARW) hỏng trên a05. | **Đã giải**: read path chết *by construction* trong DIAG (§4.2) vì `misc_fops` chưa redirect; không phải bug riêng của a05. Pipe-gate không phụ thuộc read path này. |
| Write miss | rb-erase không cập nhật ring word. | **Sắp phân định được**: §4.4 đã nối slot-2 `misc_fops` redirect vào DIAG ⇒ dump không còn mù; kết hợp sweep sẽ tách "write miss" khỏi "ring-hole". |

## 6. Việc còn lại

- [~] Sweep idx **0–6 xong** (§4.3). idx **7..15** — run26/27/28/28b đều chết
      tại idx7 (`consume-sched-enter`); idx8–15 run27 = garbage 60 B. run29:
      heartbeat v2 (device-side, sống qua reboot) + `ps -A -T` SNAP v3 để bắt
      timeline chết + thread states; Xong thì re-sweep 7..15 (hoặc env-skip
      slot-2 nếu confirmed hang).
- [x] misc_fops redirect vào DIAG bank (slot 2) — đã nối + emit (§4.4);
      chờ xác nhận `misc_fops_val == fake_fops` + `selftest_n=8` ở run kế.
- [ ] Phân định **reboot vs true-hang** cho signature `consume-sched-enter`
      (§4.6): bắt `/proc/bootreason` + pstore + `uptime` mỗi lần device drop.
- [ ] Dimensions chưa test: `SLIDE_P0_OFFSET ≠ 0` scan,
      `SLIDE_PHYSICAL_SLOT_DELAYS_USEC` tuning, diff write-path
      6.6.127 vs 6.6.102/6.6.46.
- [ ] Khi cơ chế sound: bật `APP_FOPS_ORACLE_DIAG_ONLY` off → production;
      hoàn thiện physrw (`read_ok`/`write_ok`).
- [ ] Đóng gói KernelSU module (vermagic
      `6.6.127-android15-8-abA055FXXUJDZJ1-4k`).
- [ ] Verify `APP_RELEASE_SIZE=131072` (gate `rebuild_and_copy.sh`) có đúng
      chủ đích vs ghi-chu-12-11 ghi `104128`.

## 7. Tham chiếu file

| File | Vai trò |
|---|---|
| `local-patches\a05-port\src\slide_app.c` | gate-index definition+constructor (~2420), `SLIDE_GATE_DUMP`/`SELFTEST` wrapper (~2645-2707). |
| `local-patches\a05-port\src\targets\a05m-A055FXXUJDZJ1\target.h` | extern+macro swap (131-142), CFG_PAGE_OFF=16/CFG_NEEDS_READ_FILL_OFF=80 (250-251), bank/gate constants (120-143), `ASHMEM_MISC_FOPS_OFF=0x1f9c540` (155), `ASHMEM_FOPS_OFF=0x12464a8` (156), `CONFIGFS_READ_ITER_OFF=0x46f740` (163), FOPS slot offsets (280-285). |
| `repos\Root-My-Galaxy-Payloads\src\util.c` | FOPS-DIAG bank wiring (1714-1758), bank emission (1874-1902), `configfs_read_once` (2632-2686), `try_put_blob_no_zeros`/`try_set_ashmem_name_blob` (745-779), `put_fake_fops_table` (728-743), `open_ashmem_device` (673), `kernel_read_data` (2705). |
| `repos\Root-My-Galaxy-Payloads\src\fops.c` | `audit_fake_fops_table` (40-88), `try_cfi_stage` (341+, fd open 347, misc_fops readback 358-369). |
| `repos\Root-My-Galaxy-Payloads\src\pipe.c` | `verify_p0_pipe_oracle_gate` (1082-1160), `pipe_reclaim_cache_gate` (396-465). |
| `repos\Root-My-Galaxy-Payloads\src\main.c` | DIAG flow gate trigger (533-549), pre-DIAG prepare (445-504). |
| `build\extract-JDZJ1\vmlinux.elf` + `vmlinux.nm` | disasm target + symbol addresses. |
| `build\extract-JDZJ1\run21-readpath*.sh/.out` | disasm (misc_open, ashmem_read_iter, ashmem_open, configfs_read_iter). |
| `build\extract-JDZJ1\rebuild_and_copy.sh` / `build_a05.sh` / `run_a05.ps1` / `sweep_gate_index.ps1` | build/push/run/sweep pipeline. |
| `logs\run18-console.txt`, `run19-device-log.txt`, `run20-console.txt`, `a05-run14-console.txt` | production/DIAG/gate-hit decodes. |
| `local-patches\a05-port\src\util.c` (overlay) | slot-2 `misc_fops` DIAG wiring (~1736-1744, 1906-1908); `sched_setattr_tid` (611, `SCHED_BATCH`). |
| `local-patches\a05-port\src\slide_app.c` | `app_trigger_fops_oracle_slot` + slot-2 trigger + `SLIDE_GATE_DUMP`/`SELFTEST` (2650-2723); consumer `consume-sched-enter/return` (1956-1966); pselect route (1219-1316). |
| `build\extract-JDZJ1\run24-disasm\` | disasm: `full.txt` (49 MB), `apc*.txt`, `rtmutex.txt`, `rb*.txt`, `sched_setattr.txt`, `__sched_setscheduler.txt`, `rt_mutex_setprio.txt`. |
| `build\extract-JDZJ1\run26-check1/2/3.sh` | disasm queries: PI-chain callers, `max_lock_depth` word, "Maximum lock depth" xref. |
| `build\extract-JDZJ1\summarize_run21_sweep.ps1` | tổng hợp console sweep idx. |
| `logs\run21-idx<k>-console.txt`, `run26-sweep-idx7-15.txt` | sweep idx 0–6 (run21) + idx 7–15 (run26, đang chạy). |
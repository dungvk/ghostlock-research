# Kế hoạch và Phân tích Khai thác CVE-2026-43499 (GhostLock) trên Samsung Galaxy A05

> **Mục đích:** Tài liệu nghiên cứu bảo mật, giáo dục và tự đánh giá thiết bị cá nhân.
> **Đối tượng:** Samsung Galaxy A05 (SM-A055F / SM-A055M), Android 15 / One UI 7, kernel Linux 6.6.x.
> **Trạng thái:** Chưa có exploit/profile công khai xác nhận hoạt động trên Galaxy A05.
> **Môi trường làm việc:** Windows 10/11 + WSL2 + ADB + Android NDK.
> **Nơi lưu dữ liệu:** **Ổ `F:\` (bắt buộc)** — tất cả repo, firmware, build, log, patch local đều đặt dưới `F:\ghostlock-research\`.
> **Cảnh báo:** Tài liệu không cung cấp mã khai thác hoàn chỉnh (weaponized exploit). Mọi thao tác thực hiện trên thiết bị của bạn và tự chịu rủi ro.

---

## Mục lục

1. [Tóm tắt điều hành](#1-tóm-tắt-điều-hành)
2. [Thông tin CVE-2026-43499](#2-thông-tin-cve-2026-43499)
3. [Phân tích kỹ thuật lỗ hổng](#3-phân-tích-kỹ-thuật-lỗ-hổng)
4. [Nguyên thủy khai thác và rào cản](#4-nguyên-thủy-khai-thác-và-rào-cản)
5. [Tình trạng hỗ trợ cho Samsung Galaxy A05](#5-tình-trạng-hỗ-trợ-cho-samsung-galaxy-a05)
6. [Điều kiện tiên quyết](#6-điều-kiện-tiên-quyết)
7. [Tạo cấu trúc thư mục trên ổ F:\\](#7-tạo-cấu-trúc-thư-mục-trên-ổ-f)
8. [Chuẩn bị môi trường trên Windows](#8-chuẩn-bị-môi-trường-trên-windows)
9. [Kéo dữ liệu về ổ F:\\ (chỉ đọc, không fork)](#9-kéo-dữ-liệu-về-ổ-f-chỉ-đọc-không-fork)
10. [Quy tắc không fork / không gửi merge (PR)](#10-quy-tắc-không-fork--không-gửi-merge-pr)
11. [Kế hoạch khai thác từng bước](#11-kế-hoạch-khai-thác-từng-bước)
12. [Checklist thực hiện](#12-checklist-thực-hiện)
13. [Rủi ro và biện pháp giảm thiểu](#13-rủi-ro-và-biện-pháp-giảm-thiểu)
14. [Phương án thay thế được khuyến nghị](#14-phương-án-thay-thế-được-khuyến-nghị)
15. [Tài liệu tham khảo / nguồn cần kiểm tra](#15-tài-liệu-tham-khảo--nguồn-cần-kiểm-tra)
16. [Tuyên bố miễn trừ](#16-tuyên-bố-miễn-trừ)

---

## 1. Tóm tắt điều hành

CVE-2026-43499 (tên công khai: **GhostLock**) là lỗ hổng **Use-After-Free (UAF)** trong nhân Linux, liên quan đến hệ thống con `rtmutex` và cơ chế `futex` priority-inheritance. Lỗ hổng cho phép một tiến trình cục bộ có đặc quyền thấp có thể ghi bộ nhớ kernel tùy ý, vượt KASLR và leo thang lên quyền **root**.

Tuy nhiên, **Samsung Galaxy A05 hiện không nằm trong danh sách thiết bị được hỗ trợ bởi các bản port GhostLock công khai**. Các công cụ như UniRoot / Root My Galaxy chưa có profile cho `SM-A055F` hoặc `SM-A055M`. Do đó, con đường khả thi nhất để root Galaxy A05 hiện tại là:

- Mở khóa bootloader;
- Flash recovery tùy chỉnh (TWRP/OrangeFox);
- Cài Magisk hoặc KernelSU thông qua nhân tùy chỉnh đã được cộng đồng xác nhận (ví dụ: AkiraYotsu-NH Kernel tích hợp KernelSU-Next).

Việc tự port GhostLock sang A05 là khả thi về mặt nghiên cứu nhưng đòi hỏi kiến thức sâu về kernel, reverse engineering, offset structures và vượt qua các lớp bảo vệ của Samsung (KDP, DEFEX). Rủi ro brick máy và mất dữ liệu rất cao.

Toàn bộ dữ liệu (repo, firmware, build, log, patch local) được **lưu trên ổ `F:\`** dưới thư mục gốc `F:\ghostlock-research\`. WSL2 truy cập qua `/mnt/f/ghostlock-research/`.

---

## 2. Thông tin CVE-2026-43499

| Thuộc tính | Giá trị |
|---|---|
| Mã CVE | CVE-2026-43499 |
| Tên công khai | GhostLock |
| Loại lỗ hổng | Use-After-Free (UAF) |
| Thành phần | Kernel Linux, `rtmutex`, `futex` priority-inheritance |
| Vector tấn công | Cục bộ (local) |
| Ảnh hưởng | Leo thang đặc quyền lên root |
| Mức độ nghiêm trọng | Cao / Critical |
| Kernel liên quan | Linux 6.6.x (GKI), một số bản 6.12.x |
| Thiết bị đã có port công khai | Galaxy S25 Ultra, S26, A17, A55 5G, một số OnePlus |
| Thiết bị chưa có port xác nhận | Samsung Galaxy A05 (SM-A055F/M) |

---

## 3. Phân tích kỹ thuật lỗ hổng

### 3.1 Cơ chế lỗi

- Lỗ hổng nằm trong xử lý `FUTEX_CMP_REQUEUE_PI` của hệ thống `futex`.
- Khi phát hiện deadlock, kernel trả về `-EDEADLK`.
- Hàm `remove_waiter()` thực hiện rollback nhưng **xóa nhầm con trỏ `pi_blocked_on` của tác vụ gọi** thay vì của `waiter->task`.
- Kết quả: một con trỏ `pi_blocked_on` bị treo (dangling) trỏ đến `rt_mutex_waiter` đã bị giải phóng trên kernel stack.

### 3.2 Hệ quả

- Vùng nhớ kernel stack đã giải phóng có thể bị ghi đè bằng syscall như `pselect()`.
- Kẻ tấn công tạo một fake `rt_mutex_waiter` trong vùng nhớ bị treo.
- Từ đó đạt được **ghi bộ nhớ kernel tùy ý** (arbitrary kernel write).
- Có thể vượt KASLR và cuối cùng leo thang lên quyền root.

### 3.3 Điều kiện khai thác

- Cần chạy được mã cục bộ trên thiết bị (ứng dụng hoặc tiến trình có đặc quyền thấp).
- Kernel mục tiêu phải chứa đoạn mã dính lỗi.
- Cần biết hoặc trích xuất offset của các cấu trúc kernel:
  - `task_struct`
  - `cred`
  - `pipe_inode_info`
  - `file_operations`
  - Các offset liên quan đến `rt_mutex_waiter`, `pi_blocked_on`.
- Cần vượt qua các cơ chế bảo vệ:
  - KASLR
  - SELinux
  - KDP (Kernel Data Protection) trên Samsung
  - DEFEX (Defeat Exploit) trên Samsung

---

## 4. Nguyên thủy khai thác và rào cản

### 4.1 Nguyên thủy chính

1. **Kích hoạt UAF:** Gọi `FUTEX_CMP_REQUEUE_PI` trong điều kiện deadlock để tạo dangling `pi_blocked_on`.
2. **Stack reclaim:** Dùng `pselect()` hoặc syscall tương tự để ghi đè vùng kernel stack đã giải phóng.
3. **Fake `rt_mutex_waiter`:** Tạo cấu trúc giả trong vùng nhớ bị treo.
4. **Ghi bộ nhớ kernel tùy ý:** Lợi dụng con trỏ bị treo để ghi vào địa chỉ kernel mục tiêu.
5. **Endgame:** Patch `cred`, lật `selinux_enforcing`, hoặc dùng user-mode helper để có root shell.

### 4.2 Rào cản trên Samsung

- **KDP (Kernel Data Protection):** Bảo vệ các vùng dữ liệu kernel quan trọng.
- **DEFEX (Defeat Exploit):** Phát hiện và ngăn chặn hành vi khai thác.
- **SELinux enforcing:** Hạn chế quyền của tiến trình sau khi leo thang.
- **KASLR:** Cần leak địa chỉ kernel.
- **Knox / dm-verity / AVB:** Có thể phát hiện thay đổi hệ thống.

Các bản port thành công trước đây (ví dụ cho Galaxy A17) thường phải:
- Chạy daemon nhỏ (`g4d` / `g4sh`) để duy trì root shell;
- Vô hiệu hóa hoặc lách DEFEX;
- Sử dụng kỹ thuật tránh bị phát hiện.

---

## 5. Tình trạng hỗ trợ cho Samsung Galaxy A05

### 5.1 Thông số thiết bị

| Thông số | Giá trị tham khảo |
|---|---|
| Model | SM-A055F / SM-A055M |
| Hệ điều hành | Android 15 / One UI 7 |
| Kernel | Linux 6.6.89 hoặc 6.6.127 (tùy firmware) |
| Kiến trúc | ARM64 |
| Bảo mật | SELinux enforcing, KDP, DEFEX, Knox |

### 5.2 Dự án có sẵn

- **Root-My-Galaxy-Payloads:** Có payload cho S25 Ultra, S26, A17, A55 5G. **Không có profile cho A05.**
- **UniRoot:** Hỗ trợ danh sách model/kernel đã xác thực. **A05 không nằm trong danh sách.**
- **Root My Galaxy:** Tương tự, chưa hỗ trợ A05 cho CVE-2026-43499.
- **Cộng đồng A05:** Chủ yếu dùng bootloader unlock + custom kernel + KernelSU/Magisk.

### 5.3 Kết luận về hỗ trợ

> **Không có công cụ “một chạm” (one-click) nào được xác nhận chính thức hỗ trợ Galaxy A05 cho CVE-2026-43499.**

---

## 6. Điều kiện tiên quyết

Trước khi thực hiện bất kỳ bước nào, cần đảm bảo:

- [ ] Thiết bị là của bạn, không thuộc người khác.
- [ ] Đã sao lưu toàn bộ dữ liệu quan trọng.
- [ ] Có firmware gốc để khôi phục (Odin / Samsung firmware).
- [ ] Đã cài đặt ADB và driver USB.
- [ ] Đã bật USB debugging và OEM unlocking (nếu cần).
- [ ] Có kiến thức cơ bản về Linux kernel, ARM64, reverse engineering.
- [ ] **Ổ `F:\` còn trống tối thiểu 20 GB** (cho repo + firmware + build + log).
- [ ] Chấp nhận rủi ro brick máy, mất dữ liệu, mất bảo hành.

---

## 7. Tạo cấu trúc thư mục trên ổ F:\

Toàn bộ dữ liệu của dự án **bắt buộc** lưu dưới `F:\ghostlock-research\`. Không dùng `C:\`, không dùng `D:\`, không dùng thư mục home của WSL2 (trừ khi mount tạm).

### 7.1 Cấu trúc thư mục chuẩn

```
F:\ghostlock-research\
├── repos\                         # Clone read-only các kho nguồn
│   ├── CyberMeowfia\              # exploit tham khảo
│   ├── Root-My-Galaxy-Payloads\   # payload/profile
│   └── vmlinux-to-elf\            # công cụ trích offset
├── firmware\                      # Firmware gốc để khôi phục
│   └── A05\
│       ├── SM-A055F\
│       └── SM-A055M\
├── local-patches\                 # Bản sao local (KHÔNG push)
│   └── a05-port\
│       ├── src\
│       └── patch\
├── build\                         # Output cross-compile
├── logs\                          # Log chạy thử, logcat
├── tools\                         # NDK, script phụ trợ
└── docs\                          # Tài liệu, ghi chú
```

### 7.2 Tạo folder bằng PowerShell (Windows)

Mở **PowerShell (không cần Admin)** và chạy:

```powershell
# Kiểm tra ổ F: tồn tại và còn dung lượng
Get-PSDrive F | Select-Object Name, Used, Free

# Tạo cây thư mục gốc
$root = "F:\ghostlock-research"
$dirs = @(
    "$root\repos",
    "$root\firmware\A05\SM-A055F",
    "$root\firmware\A05\SM-A055M",
    "$root\local-patches\a05-port\src",
    "$root\local-patches\a05-port\patch",
    "$root\build",
    "$root\logs",
    "$root\tools",
    "$root\docs"
)
foreach ($d in $dirs) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}

# Xác nhận
Get-ChildItem -Recurse -Directory $root | Select-Object FullName
```

### 7.3 Tạo folder bằng CMD (nếu không dùng PowerShell)

```cmd
mkdir F:\ghostlock-research
mkdir F:\ghostlock-research\repos
mkdir F:\ghostlock-research\firmware\A05\SM-A055F
mkdir F:\ghostlock-research\firmware\A05\SM-A055M
mkdir F:\ghostlock-research\local-patches\a05-port\src
mkdir F:\ghostlock-research\local-patches\a05-port\patch
mkdir F:\ghostlock-research\build
mkdir F:\ghostlock-research\logs
mkdir F:\ghostlock-research\tools
mkdir F:\ghostlock-research\docs
```

### 7.4 Truy cập từ WSL2

WSL2 tự mount ổ Windows vào `/mnt/f/`. Kiểm tra:

```bash
ls /mnt/f/ghostlock-research/
# Kết quả mong đợi: repos firmware local-patches build logs tools docs
```

Nếu `/mnt/f/` chưa xuất hiện:

```bash
sudo mkdir -p /mnt/f
sudo mount -t drvfs F: /mnt/f
```

Thêm vào `~/.bashrc` để tự động mount mỗi lần mở WSL2:

```bash
echo 'sudo mount -t drvfs F: /mnt/f 2>/dev/null || true' >> ~/.bashrc
```

### 7.5 Lưu ý về filesystem F: (NTFS) khi làm việc với WSL2

- **Quyền file:** NTFS không hỗ trợ đầy đủ permission Unix → Git có thể báo `dubious ownership`. Khắc phục:
  ```bash
  git config --global --add safe.directory /mnt/f/ghostlock-research/repos/CyberMeowfia
  ```
- **Symlink:** Repo kernel có thể có symlink → NTFS không hỗ trợ. Nếu gặp lỗi, copy repo sang `~/` tạm rồi copy kết quả build về `F:\`.
- **Tốc độ:** `F:\` trên ổ HDD/SSD sẽ chậm hơn ext4 trong WSL2. Với build lớn, cân nhắc build trong `~/` rồi `cp` output về `F:\build\`.
- **Line ending:** Git trên Windows có thể đổi LF↔CRLF → set:
  ```bash
  git config --global core.autocrlf input
  ```

### 7.6 Script tạo folder tự động (lưu tại F:\)

Tạo file `F:\ghostlock-research\docs\setup-folders.ps1`:

```powershell
# setup-folders.ps1 - Tạo cấu trúc thư mục dự án trên F:\
$ErrorActionPreference = "Stop"
$root = "F:\ghostlock-research"

if (-not (Test-Path "F:\")) {
    Write-Error "Ổ F:\ không tồn tại. Kiểm tra lại ổ đĩa."
    exit 1
}

$freeGB = [math]::Round((Get-PSDrive F).Free / 1GB, 1)
Write-Host "Dung lượng trống ổ F: $freeGB GB"
if ($freeGB -lt 20) {
    Write-Warning "Ổ F: còn dưới 20 GB. Cân nhắc giải phóng dung lượng."
}

$dirs = @(
    "$root\repos",
    "$root\firmware\A05\SM-A055F",
    "$root\firmware\A05\SM-A055M",
    "$root\local-patches\a05-port\src",
    "$root\local-patches\a05-port\patch",
    "$root\build",
    "$root\logs",
    "$root\tools",
    "$root\docs"
)
foreach ($d in $dirs) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    Write-Host "OK: $d"
}
Write-Host "`nHoàn tất. Cấu trúc tại: $root" -ForegroundColor Green
```

Chạy:

```powershell
powershell -ExecutionPolicy Bypass -File F:\ghostlock-research\docs\setup-folders.ps1
```

---

## 8. Chuẩn bị môi trường trên Windows

### 8.1 Cài đặt công cụ bắt buộc

| Công cụ | Mục đích | Nguồn cài đặt |
|---|---|---|
| **Git for Windows** | Clone dữ liệu, quản lý phiên bản | https://git-scm.com/download/win |
| **WSL2 (Ubuntu 22.04/24.04)** | Môi trường Linux để build | `wsl --install -d Ubuntu` (PowerShell Admin) |
| **Windows Terminal** | Terminal đa tab | Microsoft Store |
| **7-Zip** | Giải nén ZIP/TAR | https://www.7-zip.org/ |
| **ADB & Fastboot (Platform Tools)** | Giao tiếp với thiết bị | https://developer.android.com/tools/releases/platform-tools |
| **Python 3.10+** | Chạy script hỗ trợ | https://www.python.org/downloads/windows/ |
| **Visual Studio Code** | Soạn thảo, review code | https://code.visualstudio.com/ |

Cấu hình ADB vào PATH (PowerShell):

```powershell
$env:Path += ";C:\platform-tools"
adb version
```

### 8.2 Cài đặt NDK và công cụ vào ổ F:\ (không dùng C:\)

**Quan trọng:** Đặt NDK và toolchain trên `F:\` để không chiếm dung lượng ổ C:.

```powershell
# Tải NDK r27
$ndkDir = "F:\ghostlock-research\tools\android-ndk-r27"
New-Item -ItemType Directory -Force -Path "F:\ghostlock-research\tools" | Out-Null
Invoke-WebRequest -Uri "https://dl.google.com/android/repository/android-ndk-r27-windows.zip" `
    -OutFile "F:\ghostlock-research\tools\android-ndk-r27-windows.zip"
Expand-Archive -Path "F:\ghostlock-research\tools\android-ndk-r27-windows.zip" `
    -DestinationPath "F:\ghostlock-research\tools\"

# Kiểm tra
& "$ndkDir\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android31-clang.cmd" --version
```

### 8.3 Cài đặt công cụ trong WSL2 (Ubuntu)

Mở WSL2 và chạy:

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y build-essential git curl wget unzip \
    python3 python3-pip clang lld llvm \
    libssl-dev libelf-dev bc bison flex \
    device-tree-compiler ccache

# Cài NDK vào ổ F: (truy cập qua /mnt/f/)
cd /mnt/f/ghostlock-research/tools
wget https://dl.google.com/android/repository/android-ndk-r27-linux.zip
unzip android-ndk-r27-linux.zip
rm android-ndk-r27-linux.zip

export ANDROID_NDK_HOME=/mnt/f/ghostlock-research/tools/android-ndk-r27
export PATH=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH
```

Thêm vào `~/.bashrc` để dùng lâu dài:

```bash
cat >> ~/.bashrc <<'EOF'
export ANDROID_NDK_HOME=/mnt/f/ghostlock-research/tools/android-ndk-r27
export PATH=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH
export GHOSTLOCK_ROOT=/mnt/f/ghostlock-research
EOF
source ~/.bashrc
```

Kiểm tra:

```bash
aarch64-linux-android31-clang --version
echo $GHOSTLOCK_ROOT
```

### 8.4 Kết nối thiết bị với Windows

1. Bật **Developer options** trên A05 → bật **USB debugging**.
2. Cắm cáp USB, chấp nhận **RSA fingerprint** trên máy.
3. Kiểm tra trên PowerShell:

```powershell
adb devices
# Kết quả mong đợi:
# List of devices attached
# RXXXXXXXXXX    device
```

Nếu thấy `unauthorized` → rút cáp, cấp lại quyền USB debugging.

---

## 9. Kéo dữ liệu về ổ F:\ (chỉ đọc, không fork)

### 9.1 Nguyên tắc

- **Chỉ clone / tải về ổ `F:\`** dưới `F:\ghostlock-research\repos\`.
- **Không bấm “Fork”** trên GitHub/GitLab.
- **Không tạo Pull Request / Merge Request** lên kho nguồn.
- **Không push** bất kỳ thay đổi nào lên remote gốc.
- Mọi thay đổi (nếu có) chỉ tồn tại trong **bản sao local**, đặt tại `F:\ghostlock-research\local-patches\`.

### 9.2 Clone chỉ đọc (read-only clone) vào F:\

Mở WSL2, dùng biến `$GHOSTLOCK_ROOT` đã set ở mục 8.3:

```bash
cd /mnt/f/ghostlock-research/repos

# Nguồn exploit tham khảo (Android GKI)
git clone --depth 1 https://github.com/NebuSec/CyberMeowfia.git

# Kho payload/profile cho Galaxy (chỉ để đọc)
git clone --depth 1 https://github.com/<owner>/Root-My-Galaxy-Payloads.git

# Công cụ hỗ trợ trích xuất offset
git clone --depth 1 https://github.com/<owner>/vmlinux-to-elf.git
```

> **Lưu ý:** Thay `<owner>` bằng chủ sở hữu thực tế của kho tại thời điểm bạn thực hiện. Nếu kho không tồn tại hoặc đổi tên, tìm bằng từ khóa trên GitHub Search.

Xử lý cảnh báo `dubious ownership` trên NTFS:

```bash
git config --global --add safe.directory /mnt/f/ghostlock-research/repos/CyberMeowfia
git config --global --add safe.directory /mnt/f/ghostlock-research/repos/Root-My-Galaxy-Payloads
git config --global --add safe.directory /mnt/f/ghostlock-research/repos/vmlinux-to-elf
```

### 9.3 Tải bản phát hành (release) vào F:\

Nếu kho có **Releases** (file ZIP/TAR đã build sẵn), ưu tiên tải release:

```bash
cd /mnt/f/ghostlock-research/repos
wget -O ghostlock-release.zip https://github.com/<owner>/<repo>/releases/download/<tag>/<file>.zip
unzip ghostlock-release.zip -d ghostlock-release/
rm ghostlock-release.zip
```

### 9.4 Tải firmware gốc của A05 vào F:\firmware\A05\ (để khôi phục khi cần)

- Truy cập **SamMobile** hoặc **SamFw**.
- Tìm đúng model: `SM-A055F` hoặc `SM-A055M`.
- Chọn đúng region (XEV, XXV, v.v.) và phiên bản build tương ứng.
- Tải file `.zip` chứa 4 file: `AP`, `BL`, `CP`, `CSC`.
- Lưu vào:
  - `F:\ghostlock-research\firmware\A05\SM-A055F\`
  - hoặc `F:\ghostlock-research\firmware\A05\SM-A055M\`

Kiểm tra trên PowerShell:

```powershell
Get-ChildItem -Recurse F:\ghostlock-research\firmware\A05\ | Select-Object FullName, Length
```

### 9.5 Kiểm tra tính toàn vẹn dữ liệu đã kéo

```bash
cd /mnt/f/ghostlock-research/repos
sha256sum CyberMeowfia/* 2>/dev/null | tee /mnt/f/ghostlock-research/logs/sha256-repos.txt
# So sánh với checksum công bố trong repo (nếu có)
```

### 9.6 Cấu trúc thư mục làm việc sau khi kéo dữ liệu

```
F:\ghostlock-research\
├── repos\
│   ├── CyberMeowfia\              # exploit tham khảo (read-only)
│   ├── Root-My-Galaxy-Payloads\   # payload/profile (read-only)
│   └── vmlinux-to-elf\            # công cụ trích offset
├── firmware\
│   └── A05\
│       ├── SM-A055F\
│       └── SM-A055M\
├── local-patches\
│   └── a05-port\
│       ├── src\
│       └── patch\
├── build\
├── logs\
├── tools\
│   └── android-ndk-r27\
└── docs\
```

---

## 10. Quy tắc không fork / không gửi merge (PR)

Để tránh ảnh hưởng đến các kho dữ liệu nguồn và tránh rủi ro pháp lý / đạo đức, tuân thủ nghiêm ngặt:

### 10.1 Không fork

- ❌ Không bấm nút **Fork** trên GitHub/GitLab/Bitbucket.
- ❌ Không tạo bản sao public dưới tài khoản của bạn.
- ✅ Nếu cần tùy biến: copy từ `F:\ghostlock-research\repos\` sang `F:\ghostlock-research\local-patches\a05-port\` bằng lệnh `cp -r`, **không** dùng `git fork`.

### 10.2 Không gửi merge / PR

- ❌ Không tạo **Pull Request** lên kho gốc.
- ❌ Không tạo **Merge Request** lên kho gốc.
- ❌ Không gửi **patch qua email** đến maintainer.
- ❌ Không mở **issue** chứa mã khai thác hoặc log nhạy cảm.
- ✅ Nếu muốn báo lỗi bảo mật: dùng **kênh bảo mật riêng** của maintainer (security@, GitHub Security Advisory), **không kèm exploit**.

### 10.3 Không push lên remote gốc

Kiểm tra remote trước khi thao tác:

```bash
cd /mnt/f/ghostlock-research/repos/CyberMeowfia
git remote -v
# Nếu remote là kho gốc → KHÔNG push
```

Nếu vô tình cấu hình remote gốc và muốn chắc chắn không push:

```bash
git remote set-url --push origin DISABLED
# hoặc
git remote remove origin
```

### 10.4 Giữ nguyên giấy phép và bản quyền

- Giữ nguyên header bản quyền trong mọi file.
- Không xóa thông tin tác giả.
- Nếu tái sử dụng code, ghi rõ nguồn trong `F:\ghostlock-research\docs\NOTICE.md`.
- Tuân thủ giấy phép của từng kho (GPL-2.0, MIT, Apache-2.0, v.v.).

### 10.5 Chỉ chia sẻ trong phạm vi hợp pháp

- Không đăng mã khai thác lên diễn đàn công khai.
- Không chia sẻ qua kênh không kiểm soát.
- Chỉ trao đổi với người có trách nhiệm (nhà nghiên cứu, maintainer, CERT).

---

## 11. Kế hoạch khai thác từng bước

> **Ghi chú:** Đây là kế hoạch nghiên cứu. Không có mã khai thác hoàn chỉnh trong tài liệu này.

### Bước 1: Thu thập thông tin chính xác về thiết bị

Kết nối thiết bị với máy tính (PowerShell) và chạy:

```powershell
adb shell getprop ro.build.display.id
adb shell uname -r
adb shell getprop ro.product.model
adb shell getprop ro.build.version.release
adb shell getprop ro.build.version.security_patch

# Lưu log thông tin thiết bị vào F:\logs\
adb shell "getprop | grep -E 'ro.build|ro.product|uname'" `
    | Out-File -Encoding utf8 F:\ghostlock-research\logs\device-info.txt
```

Ghi lại:

- Phiên bản kernel đầy đủ (ví dụ: `6.6.89-android15-8-abA055FXXSIDZI3-4k`);
- Build ID;
- Model chính xác;
- Security patch level.

### Bước 2: Tìm kiếm payload/profile có sẵn (chỉ đọc)

- Truy cập kho `Root-My-Galaxy-Payloads` trên GitHub.
- Tìm thư mục hoặc file JSON khớp với:
  - Model: `SM-A055F` hoặc `SM-A055M`;
  - Kernel version: `6.6.89` hoặc `6.6.127`;
  - Build ID tương ứng.
- Kiểm tra kho `UniRoot` xem có profile ẩn hoặc đang phát triển cho A05 không.
- Kiểm tra các diễn đàn XDA, Telegram, GitHub issues liên quan đến GhostLock và A05.
- **Không fork, không PR** các kho này (xem mục 10).

### Bước 3: Tự port exploit (nếu không có sẵn)

#### 3.1 Copy source sang local-patches (không fork)

```bash
cd /mnt/f/ghostlock-research
cp -r repos/CyberMeowfia/* local-patches/a05-port/src/
# Từ đây mọi chỉnh sửa chỉ trong local-patches/a05-port/src/
```

#### 3.2 Trích xuất offset

Cần trích xuất offset của các cấu trúc từ **chính xác nhân của Galaxy A05**:

- `task_struct`
- `cred`
- `pipe_inode_info`
- `file_operations`
- `rt_mutex_waiter`
- `pi_blocked_on`

Công cụ gợi ý:

- `vmlinux-to-elf` (đã clone trong `F:\ghostlock-research\repos\vmlinux-to-elf\`)
- `readelf`, `objdump`
- Đọc `/proc/kallsyms` (nếu có quyền)
- So sánh với kernel GKI cùng phiên bản

Lưu kết quả offset vào `F:\ghostlock-research\local-patches\a05-port\patch\offsets.json`.

#### 3.3 Điều chỉnh kỹ thuật

- Tái sử dụng kỹ thuật từ bản port OnePlus:
  - `pselect` stack reclaim;
  - Fake `rt_mutex_waiter`;
  - Constrained rb-erase pointer write.
- Viết lại phần endgame cho A05:
  - Patch `cred`;
  - Lật `selinux_enforcing`;
  - Hoặc dùng user-mode helper.
- Xử lý KDP và DEFEX:
  - Nghiên cứu cách vô hiệu hóa hoặc lách;
  - Tham khảo daemon `g4d` / `g4sh` từ các bản port trước.

#### 3.4 Cross-compile trên WSL2, output ra F:\build\

```bash
cd /mnt/f/ghostlock-research/local-patches/a05-port/src
export ANDROID_NDK_HOME=/mnt/f/ghostlock-research/tools/android-ndk-r27
export PATH=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH

aarch64-linux-android31-clang \
    -O2 -fPIE -pie -static \
    -o /mnt/f/ghostlock-research/build/ghostlock-a05 exploit.c 2>&1 \
    | tee /mnt/f/ghostlock-research/logs/build-$(date +%Y%m%d-%H%M%S).log
```

Kiểm tra file build:

```bash
file /mnt/f/ghostlock-research/build/ghostlock-a05
# ELF 64-bit LSB pie executable, ARM aarch64, ...
```

#### 3.5 Đẩy file sang thiết bị qua ADB (từ Windows, dùng F:\build\)

Mở PowerShell trên Windows:

```powershell
adb push F:\ghostlock-research\build\ghostlock-a05 /data/local/tmp/
adb shell chmod 755 /data/local/tmp/ghostlock-a05
adb shell /data/local/tmp/ghostlock-a05 --help
```

### Bước 4: Kiểm thử trong môi trường an toàn (log ra F:\logs\)

```powershell
adb logcat > F:\ghostlock-research\logs\run-$(Get-Date -Format yyyyMMdd-HHmmss).log
```

- Nếu có thể, thử nghiệm trên thiết bị/emulator có cùng kernel.
- Chạy trong môi trường cách ly.
- Ghi log đầy đủ vào `F:\ghostlock-research\logs\`.
- Chuẩn bị phương án khôi phục firmware (đã tải ở mục 9.4).

### Bước 5: Đóng gói và kiểm chứng

- Đóng gói exploit thành công cụ có kiểm soát, đặt tại `F:\ghostlock-research\build\`.
- Kiểm tra root shell ổn định.
- Đảm bảo có thể khôi phục trạng thái ban đầu (firmware ở `F:\ghostlock-research\firmware\A05\`).
- Không phát tán mã khai thác chưa được kiểm chứng.
- **Không push/fork/PR** lên kho nguồn.

---

## 12. Checklist thực hiện

### Trước khi bắt đầu

- [ ] Sao lưu dữ liệu.
- [ ] **Ổ `F:\` còn ≥ 20 GB trống.**
- [ ] **Đã tạo cấu trúc thư mục `F:\ghostlock-research\` (mục 7).**
- [ ] Tải firmware gốc vào `F:\ghostlock-research\firmware\A05\`.
- [ ] Cài ADB, driver USB trên Windows.
- [ ] Bật USB debugging trên A05.
- [ ] Ghi lại thông tin kernel/build vào `F:\ghostlock-research\logs\device-info.txt`.
- [ ] Đọc tài liệu về CVE-2026-43499.
- [ ] **Cài WSL2 + NDK vào `F:\ghostlock-research\tools\` (mục 8).**

### Trong quá trình nghiên cứu

- [ ] Xác định chính xác phiên bản kernel.
- [ ] Tìm payload/profile có sẵn (chỉ đọc, mục 9).
- [ ] Clone repo vào `F:\ghostlock-research\repos\` (không fork).
- [ ] Trích xuất offset cần thiết → `local-patches\a05-port\patch\`.
- [ ] Viết/modify exploit trong `local-patches\a05-port\src\`.
- [ ] Cross-compile bằng NDK, output ra `F:\ghostlock-research\build\`.
- [ ] Push qua ADB, kiểm thử trong môi trường cách ly.
- [ ] Xử lý KDP/DEFEX/SELinux.
- [ ] Ghi log vào `F:\ghostlock-research\logs\` và đánh giá kết quả.

### Tuân thủ quy tắc dữ liệu

- [ ] Không fork kho nguồn.
- [ ] Không tạo PR/MR.
- [ ] Không push lên remote gốc.
- [ ] Giữ nguyên bản quyền/giấy phép.
- [ ] Chỉ lưu thay đổi trong `F:\ghostlock-research\local-patches\`.

### Sau khi hoàn tất

- [ ] Kiểm tra root shell.
- [ ] Đánh giá tính ổn định.
- [ ] Có phương án khôi phục (firmware gốc ở `F:\ghostlock-research\firmware\A05\`).
- [ ] Không chia sẻ mã khai thác trái phép.

---

## 13. Rủi ro và biện pháp giảm thiểu

| Rủi ro | Mức độ | Biện pháp giảm thiểu |
|---|---|---|
| Brick máy | Cao | Sao lưu firmware vào `F:\ghostlock-research\firmware\A05\`, dùng Odin khôi phục |
| Mất dữ liệu | Cao | Sao lưu toàn bộ trước khi thực hiện |
| Treo máy / bootloop | Trung bình | Chuẩn bị recovery, firmware gốc |
| Mất bảo hành | Cao | Chấp nhận hoặc không thực hiện |
| Giảm bảo mật | Trung bình | Root tạm thời, không dùng cho thiết bị chính |
| Vi phạm pháp luật | Cao | Chỉ thực hiện trên thiết bị sở hữu |
| Ảnh hưởng kho nguồn | Trung bình | Tuân thủ mục 10: không fork/PR/push |
| **Hỏng ổ F:\\ / mất dữ liệu trên F:\\** | **Trung bình** | **Backup `F:\ghostlock-research\` sang ổ khác định kỳ** |
| **Ổ F:\\ đầy dung lượng** | **Thấp** | **Theo dõi dung lượng, dọn `build\` cũ, xóa `.zip` sau khi giải nén** |

---

## 14. Phương án thay thế được khuyến nghị

Đối với Samsung Galaxy A05, phương án **khả thi và ít rủi ro hơn** là:

1. **Mở khóa bootloader** (nếu được phép).
2. **Flash TWRP/OrangeFox recovery** phù hợp.
3. **Cài Magisk hoặc KernelSU** thông qua nhân tùy chỉnh.
4. Sử dụng nhân đã được cộng đồng xác nhận, ví dụ:
   - **AkiraYotsu-NH Kernel** tích hợp KernelSU-Next.

Ưu điểm:

- Đã được cộng đồng kiểm chứng;
- Ít rủi ro hơn tự port exploit kernel;
- Root ổn định hơn;
- Có tài liệu hướng dẫn cụ thể.

Nhược điểm:

- Cần mở khóa bootloader (có thể mất bảo hành, mất dữ liệu);
- Một số ứng dụng ngân hàng có thể phát hiện root.

---

## 15. Tài liệu tham khảo / nguồn cần kiểm tra

> Các nguồn dưới đây cần được kiểm tra và xác minh tại thời điểm thực hiện.
> **Chỉ đọc – không fork – không PR.**

- `NebuSec/CyberMeowfia` — source code GhostLock (Android GKI).
- `Root-My-Galaxy-Payloads` — payload/profile cho các dòng Galaxy.
- `UniRoot` — công cụ root dựa trên CVE-2026-43499.
- `Root My Galaxy` — ứng dụng root cho Samsung.
- XDA Forums — thảo luận về Galaxy A05 và KernelSU.
- GitHub — tìm kiếm `AkiraYotsu-NH Kernel`, `KernelSU-Next`, `Galaxy A05 root`.
- Tài liệu kernel Linux về `rtmutex`, `futex`, `FUTEX_CMP_REQUEUE_PI`.
- Tài liệu về KDP, DEFEX, SELinux trên Samsung.
- Android Developer — Platform Tools (ADB/Fastboot).
- Android NDK — cross-compile ARM64.
- Microsoft Learn — WSL2 và mount ổ Windows (`/mnt/f/`).

---

## 16. Tuyên bố miễn trừ

Tài liệu này chỉ dành cho mục đích nghiên cứu bảo mật và giáo dục. Tác giả không chịu trách nhiệm cho bất kỳ thiệt hại nào do việc sử dụng thông tin này gây ra. Không sử dụng thông tin trong tài liệu này để tấn công thiết bị không thuộc sở hữu của bạn. Việc khai thác lỗ hổng trên thiết bị của người khác là bất hợp pháp.

Người thực hiện cam kết:
- Không fork, không PR/MR, không push lên các kho dữ liệu nguồn.
- Giữ nguyên bản quyền và giấy phép.
- Chỉ lưu thay đổi trong bản sao local (`F:\ghostlock-research\local-patches\`).
- **Lưu toàn bộ dữ liệu dự án trên ổ `F:\` dưới `F:\ghostlock-research\`.**
- Chịu trách nhiệm về mọi rủi ro phát sinh trên thiết bị của mình.

---

**Hết tài liệu.**
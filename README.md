# ghostlock-research

Workspace lưu trữ tài liệu, cấu hình, patch cục bộ và kết quả làm việc trên **Samsung Galaxy A05 (`SM-A055F`)**, bản build **`A055FXXUJDZJ1`** (region `XXV`).

> **Lưu ý về file dung lượng lớn**: Các file firmware, image kernel, bộ build, NDK và log nặng không nằm trực tiếp trong Git (đã được loại trừ trong `.gitignore`) mà được lưu trữ đầy đủ trên **Google Drive**. Xem danh sách link tải trực tiếp tại [`docs/LARGE-FILES-DRIVE.md`](docs/LARGE-FILES-DRIVE.md).

---

## 1. Cấu trúc thư mục

| Đường dẫn | Lưu trên Git | Mô tả |
| --- | :---: | --- |
| [`docs/`](docs/) | Có | Ghi chú tiến trình, kế hoạch, tổng hợp hướng phát triển, script tạo thư mục và danh sách link Google Drive |
| [`local-patches/a05-port/`](local-patches/a05-port/) | Có | Các file nguồn/patch cục bộ và cấu hình target `a05m-A055FXXUJDZJ1` |
| [`artifacts/a05m-A055FXXUJDZJ1/`](artifacts/a05m-A055FXXUJDZJ1/) | Có | Các artifact đã biên dịch cho target `a05m-A055FXXUJDZJ1` |
| [`exploits/`](exploits/) | Có | File mẫu kiểm thử cục bộ (`ret2win.c`, `ret2win`) |
| [`tools/wsl-toolcheck.sh`](tools/wsl-toolcheck.sh) | Có | Script kiểm tra các công cụ có sẵn trong môi trường WSL |
| `firmware/` | Google Drive | Firmware gốc `SM-A055F` (`A055FXXUJDZJ1_XXV.zip`, 6.48 GB — tách thành 11 phần 600 MB) |
| `build/` | Google Drive | `boot.img`, `vmlinux.elf`, workspace giải nén `extract-JDZJ1` và thư mục `a05-build` |
| `logs/` | Google Drive | Toàn bộ log console, device log, sweep log và logcat (`logs.tar.gz`) |
| `tools/` (NDK, Samloader) | Google Drive | `android-ndk-r27c-linux.zip`, `samloader-win.zip` |
| `repos/` | Upstream Git | 3 repository tham khảo từ GitHub (chưa chỉnh sửa cục bộ, xem mục 4) |

---

## 2. Danh mục tài liệu trong `docs/`

Đọc theo thứ tự sau để nắm nhanh ngữ cảnh và hiện trạng dự án:

1. [`docs/ke-hoach-ghostlock-a05.md`](docs/ke-hoach-ghostlock-a05.md) — Kế hoạch tổng thể cho thiết bị `SM-A055F`
2. [`docs/ghi-chu-tien-trinh-2026-12-11.md`](docs/ghi-chu-tien-trinh-2026-12-11.md) — Ghi chú tiến trình ngày 2026-12-11
3. [`docs/ghi-chu-tien-trinh-2026-12-14.md`](docs/ghi-chu-tien-trinh-2026-12-14.md) — Ghi chú tiến trình ngày 2026-12-14
4. [`docs/tong-hop-va-huong-phat-trien.md`](docs/tong-hop-va-huong-phat-trien.md) — Tổng hợp kết quả hiện tại và định hướng tiếp theo
5. [`docs/LARGE-FILES-DRIVE.md`](docs/LARGE-FILES-DRIVE.md) — Danh sách link Google Drive cho toàn bộ file dung lượng lớn và lệnh khôi phục
6. [`docs/setup-folders.ps1`](docs/setup-folders.ps1) — Script PowerShell khởi tạo cấu trúc thư mục chuẩn

---

## 3. Liên kết nhanh Google Drive

- **Thư mục gốc**: https://drive.google.com/drive/folders/1BJdlNcMedBa0G06CeDts4BKAioOIHecR

| Nhóm | Thư mục Drive | Nội dung chính |
| --- | --- | --- |
| `firmware/` | [Mở trên Drive](https://drive.google.com/drive/folders/1SNHI8rxY6RwaBimLWVm6lqdF-dv42kQw) | `A055FXXUJDZJ1_XXV.zip.part00` → `part10` (6.48 GB) |
| `build/` | [Mở trên Drive](https://drive.google.com/drive/folders/1XfSW5QMCt08uM_0qDPnnZfRfa7i99z4O) | `boot.img`, `vmlinux.elf`, `build-extract-JDZJ1.tar.gz`, `build-a05-build.tar.gz` |
| `tools/` | [Mở trên Drive](https://drive.google.com/drive/folders/1pk4VdXKdsuDIIai3LL6euHoZEwsP8x6r) | `android-ndk-r27c-linux.zip`, `samloader-win.zip` |
| `logs/` | [Mở trên Drive](https://drive.google.com/drive/folders/1Z94UNblStrtaiT2dmO9TxO6uvJaNjsHA) | `logs.tar.gz` (nén từ 193 MB toàn bộ `logs/`) |

Chi tiết từng file ID và lệnh ghép/giải nén xem tại [`docs/LARGE-FILES-DRIVE.md`](docs/LARGE-FILES-DRIVE.md).

---

## 4. Khôi phục toàn bộ workspace cục bộ

### Bước 1: Clone repo này

```bash
git clone https://github.com/dungvk/ghostlock-research.git
cd ghostlock-research
```

### Bước 2: Clone các repository tham khảo (`repos/`)

```bash
mkdir -p repos
git clone https://github.com/NebuSec/CyberMeowfia.git repos/CyberMeowfia
git clone https://github.com/BuSung-dev/Root-My-Galaxy-Payloads.git repos/Root-My-Galaxy-Payloads
git clone https://github.com/marin-m/vmlinux-to-elf.git repos/vmlinux-to-elf
```

### Bước 3: Tải và giải nén các file lớn từ Google Drive

Tải các file cần thiết từ [`docs/LARGE-FILES-DRIVE.md`](docs/LARGE-FILES-DRIVE.md), sau đó giải nén vào đúng vị trí:

```bash
# Logs
tar -xzf logs.tar.gz

# Build workspace (a05-build và extract-JDZJ1)
mkdir -p build
tar -xzf build-a05-build.tar.gz -C build
tar -xzf build-extract-JDZJ1.tar.gz -C build

# Firmware (ghép 11 phần .part00 .. .part10)
mkdir -p firmware/A05/SM-A055F
cat A055FXXUJDZJ1_XXV.zip.part* > firmware/A05/SM-A055F/A055FXXUJDZJ1_XXV.zip
# Trên Windows CMD dùng:
# copy /b A055FXXUJDZJ1_XXV.zip.part* firmware\A05\SM-A055F\A055FXXUJDZJ1_XXV.zip

# Tools
mkdir -p tools
unzip android-ndk-r27c-linux.zip -d tools/
unzip samloader-win.zip -d tools/samloader/
```

### Bước 4: Kiểm tra môi trường

- Trên Windows (PowerShell): chạy `.\docs\setup-folders.ps1` nếu cần tạo lại khung thư mục trống.
- Trên WSL/Linux: chạy `bash tools/wsl-toolcheck.sh` để kiểm tra các công cụ dòng lệnh.

---

## 5. Quy ước khi làm việc & commit

- Không commit các file dung lượng lớn (firmware, image `.img`, `vmlinux.elf`, thư mục `build/`, `logs/`, `repos/`, SDK/NDK) vào Git — hãy đưa lên Google Drive và cập nhật link trong [`docs/LARGE-FILES-DRIVE.md`](docs/LARGE-FILES-DRIVE.md).
- Mọi ghi chú tiến trình mới đặt trong `docs/` theo định dạng `ghi-chu-tien-trinh-YYYY-MM-DD.md`.
- Các thay đổi cục bộ so với repo gốc lưu tách riêng trong `local-patches/`.

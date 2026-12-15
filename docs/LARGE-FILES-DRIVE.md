# Large Files Archive (Google Drive)

Các file dung lượng lớn không được commit trực tiếp lên Git mà được lưu trên Google Drive.

- **Thư mục gốc trên Google Drive**: https://drive.google.com/drive/folders/1BJdlNcMedBa0G06CeDts4BKAioOIHecR

## Danh sách file & thư mục

### 1. `firmware/`
- **Thư mục Drive**: https://drive.google.com/drive/folders/1SNHI8rxY6RwaBimLWVm6lqdF-dv42kQw
- `A055FXXUJDZJ1_XXV.zip` (`6,790,787,530` bytes ≈ 6.48 GB — firmware đầy đủ `SM-A055F` region `XXV`, gồm `AP_*.tar.md5`, `BL_*.tar.md5`, `CP_*.tar.md5`, `CSC_*.tar.md5`), được tách thành 11 phần 600 MB để tải ổn định:
  - `A055FXXUJDZJ1_XXV.zip.part00` (600 MB): https://drive.google.com/file/d/1ja41ri3m_XrvCuvnJOLmZtsGBg6uJ21d/view
  - `A055FXXUJDZJ1_XXV.zip.part01` (600 MB): https://drive.google.com/file/d/1vjyVa2H0C2q2kV4yyEukJH-_7Og6U2dU/view
  - `A055FXXUJDZJ1_XXV.zip.part02` (600 MB): https://drive.google.com/file/d/1cJuat4BRQgovXqrbAdgbqiJJFCHQy_sG/view
  - `A055FXXUJDZJ1_XXV.zip.part03` (600 MB): https://drive.google.com/file/d/1pQOzAUqKDJHyYZt4DXssT2qDeXRapJk4/view
  - `A055FXXUJDZJ1_XXV.zip.part04` (600 MB): https://drive.google.com/file/d/11k1KpWCTEshsudbCJ75TAOCkhlYHPT19/view
  - `A055FXXUJDZJ1_XXV.zip.part05` (600 MB): https://drive.google.com/file/d/1rnKJmSgTHU_Ya8nYSopNt-DQtbCWdN9m/view
  - `A055FXXUJDZJ1_XXV.zip.part06` (600 MB): https://drive.google.com/file/d/1xyoNXctkoElCsrcECZNY0G6H16J4MG3b/view
  - `A055FXXUJDZJ1_XXV.zip.part07` (600 MB): https://drive.google.com/file/d/1dNlTTLO-wstxXCTfjhG2o7Qn8ZXdPuKg/view
  - `A055FXXUJDZJ1_XXV.zip.part08` (600 MB): https://drive.google.com/file/d/1mObgu7H4RzqLky6P6pywFv4Mq2QzJbaA/view
  - `A055FXXUJDZJ1_XXV.zip.part09` (600 MB): https://drive.google.com/file/d/1EKxTqeBF0re-uORXFPDDxGOUK0U0DBNL/view
  - `A055FXXUJDZJ1_XXV.zip.part10` (476.2 MB): https://drive.google.com/file/d/1aPhtROOyrrSXbyU0ANu4nN-Yy1JW0jNY/view

### 2. `build/`
- **Thư mục Drive**: https://drive.google.com/drive/folders/1XfSW5QMCt08uM_0qDPnnZfRfa7i99z4O
- `boot.img` (32 MB): https://drive.google.com/file/d/1JlonJ_zcMjJL2bcvRx8scL0BNrxEtflI/view
- `vmlinux.elf` (37.64 MB): https://drive.google.com/file/d/1gjV_4kEzOQVImraE19R8Bcf0AbgSFMLL/view
- `build-extract-JDZJ1.tar.gz` (233.56 MB — toàn bộ `build/extract-JDZJ1/` trừ `AP_*.tar.md5` và `meta-data/fota.zip` đã có trong `A055FXXUJDZJ1_XXV.zip`): https://drive.google.com/file/d/1zBaUmIk8ekOvt20WbG4cD7ljrwo_EQCx/view
- `build-a05-build.tar.gz` (65.11 MB — toàn bộ `build/a05-build/`): https://drive.google.com/file/d/1u-NumCvm5ojvyrc_eIeJOdzVVU8HC0uS/view

### 3. `tools/`
- **Thư mục Drive**: https://drive.google.com/drive/folders/1pk4VdXKdsuDIIai3LL6euHoZEwsP8x6r
- `android-ndk-r27c-linux.zip` (633.23 MB): https://drive.google.com/file/d/1HMOIVa6wnnnct7xScSkok3O8sdxvSURS/view
- `samloader-win.zip` (1.4 MB): https://drive.google.com/file/d/1g0JjzPl2HpLABeWzV8W8SfXANpVF2gZe/view

### 4. `logs/`
- **Thư mục Drive**: https://drive.google.com/drive/folders/1Z94UNblStrtaiT2dmO9TxO6uvJaNjsHA
- `logs.tar.gz` (19.82 MB nén từ 193 MB toàn bộ `logs/`): https://drive.google.com/file/d/17V2Tr9FSlyy4NaxwOgwt63BOjiF53MJp/view

## Hướng dẫn khôi phục cục bộ

```bash
# Giải nén logs/
tar -xzf logs.tar.gz

# Giải nén build/
mkdir -p build
tar -xzf build-a05-build.tar.gz -C build
tar -xzf build-extract-JDZJ1.tar.gz -C build

# Ghép lại và đặt firmware vào đúng vị trí
mkdir -p firmware/A05/SM-A055F
# Trên Linux/macOS/WSL:
cat A055FXXUJDZJ1_XXV.zip.part* > firmware/A05/SM-A055F/A055FXXUJDZJ1_XXV.zip
# Hoặc trên Windows CMD:
# copy /b A055FXXUJDZJ1_XXV.zip.part* firmware\A05\SM-A055F\A055FXXUJDZJ1_XXV.zip

# Giải nén tools/
mkdir -p tools
unzip android-ndk-r27c-linux.zip -d tools/
unzip samloader-win.zip -d tools/samloader/
```

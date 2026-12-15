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

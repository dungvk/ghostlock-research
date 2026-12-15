#!/usr/bin/env bash
# Kiểm tra toolchain trong WSL2 theo mục 8.3 của kế hoạch
for t in python3 pip3 bpftool llvm-nm llvm-objdump clang gcc make git curl tar xz lz4; do
  p=$(command -v "$t" 2>/dev/null)
  if [ -n "$p" ]; then echo "OK      $t -> $p"; else echo "MISSING $t"; fi
done
python3 --version 2>/dev/null || true
python3 -c 'import lz4' 2>/dev/null && echo 'OK      python lz4 module' || echo 'MISSING python lz4 module'
ls /mnt/f/ghostlock-research >/dev/null 2>&1 && echo 'OK      /mnt/f mount' || echo 'MISSING /mnt/f mount'

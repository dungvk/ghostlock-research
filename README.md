# ghostlock-research

Research workspace for Samsung Galaxy A05 (`SM-A055F`, build `A055FXXUJDZJ1`).

## Repository Structure

| Path | Tracked in Git | Description |
| --- | --- | --- |
| `docs/` | Yes | Progress notes, plans, setup script, and [Large Files on Google Drive](docs/LARGE-FILES-DRIVE.md) |
| `local-patches/` | Yes | Local patches and target configs (`a05-port/`) |
| `artifacts/` | Yes | Compiled artifacts for `a05m-A055FXXUJDZJ1` |
| `exploits/` | Yes | Local test source and binary (`ret2win`) |
| `tools/wsl-toolcheck.sh` | Yes | WSL environment check script |
| `firmware/` | No (Drive) | Full Samsung A05 firmware (`A055FXXUJDZJ1_XXV.zip`, 6.48 GB) |
| `build/` | No (Drive) | Extracted firmware images, `vmlinux.elf`, build workspace |
| `logs/` | No (Drive) | Console, device, sweep, and logcat logs |
| `tools/` (archives/SDK) | No (Drive) | Android NDK r27c, Samloader |
| `repos/` | No (Upstream) | External reference repositories (clone commands below) |

## Large Files (Google Drive)

All large files (`firmware/`, `build/`, `tools/`, `logs/`) are excluded via `.gitignore` and stored on Google Drive.
See [docs/LARGE-FILES-DRIVE.md](docs/LARGE-FILES-DRIVE.md) for direct download links and restore instructions.

## External Reference Repositories (`repos/`)

The `repos/` directory contains clean upstream clones (not committed to this repo):

```bash
mkdir -p repos
git clone https://github.com/NebuSec/CyberMeowfia.git repos/CyberMeowfia
git clone https://github.com/BuSung-dev/Root-My-Galaxy-Payloads.git repos/Root-My-Galaxy-Payloads
git clone https://github.com/marin-m/vmlinux-to-elf.git repos/vmlinux-to-elf
```

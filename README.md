# KineDex

**KineDex**, Windows PE zararlı yazılımlarını izole sanal makineler (Hyper-V, QEMU, VirtualBox) içinde çalıştırarak dinamik telemetri toplayan, Rust ile yazılmış açık kaynaklı bir sandbox orkestratörüdür.

**Dex Ekosistemi** içindeki yeri:
- **AsphDex** (`MalScannerDesktop`): Statik analiz ve davranış raporu birleştirme
- **KineDex** (`malactivescan`): İzole VM orkestrasyonu, canlı çalıştırma, ağ sinkhole ve telemetri toplama + GUI
- **VespDex**: Toplanan v1 telemetri yakalamalarını (`capture.json`) zaman çizelgesi, process ağacı ve `asphdex-behavior-report` v1 çıktısına dönüştürme
- **Banshee**: DNS ve ağ olaylarından IOC (domain/IP) çıkarımı

## Workspace Mimarisi

```text
crates/
├── kinedex-protocol     # Host <-> Guest IPC çerçeveleri ve ortak olay şemaları
├── kinedex-ecosystem    # VespDex v1 Capture doğrulama ve uyumluluk köprüsü
├── kinedex-analyzer     # Statik PE ön-analiz, MITRE ATT&CK kuralları, HTML rapor
├── kinedex-vm           # VmBackend trait'i (Hyper-V, QEMU, VirtualBox, DryRun)
├── kinedex-network      # İzole ağ politikası ve Host-side DNS/HTTP sinkhole
├── kinedex-orchestrator # Analiz yaşam döngüsü, SHA-256 doğrulama, canlı event bus
├── kinedex-guest-agent  # Windows VM içinde çalışacak Win32 Job + telemetri ajanı
├── kinedex-cli          # Komut satırı arayüzü (`kinedex`)
└── kinedex-gui          # Native masaüstü kontrol paneli (`eframe` + `wgpu`)
```

## Hızlı Başlangıç

> **Güvenlik Notu:** Varsayılan backend `dry-run` olarak ayarlıdır. Hiçbir örnek dosya Host işletim sisteminde çalıştırılmaz. Gerçek zararlı analizi yalnızca izole edilmiş bir VM snapshot'ı üzerinde çalıştırılmalıdır.

```powershell
# Tüm workspace testlerini ve derlemeyi doğrula
cargo test --workspace

# Ortam ve hypervisor kontrolü
cargo run -p kinedex-cli -- doctor

# Dry-run simülasyonu ile VespDex uyumlu capture.json üret
cargo run -p kinedex-cli -- analyze .\Cargo.toml --backend dry-run --out .\runs

# Masaüstü GUI'yi başlat
cargo run -p kinedex-gui

# Tek parça taşınabilir Windows .exe paketi üret (target/dist/)
cargo build --release --workspace
.\scripts\package-windows.ps1
```

Detaylı mimari tasarım için [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), Hyper-V izole VM kurulumu için [docs/VM_SETUP.md](docs/VM_SETUP.md) dosyasına bakın.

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
├── kinedex-protocol     # Host <-> Guest IPC çerçeveleri, ortak olay şemaları ve RGB24 BMP ekran karesi
├── kinedex-ecosystem    # VespDex v1 Capture doğrulama ve Dex Ekosistemi uyumluluk köprüsü
├── kinedex-analyzer     # Statik PE IAT/EAT/Overlay/ImpHash, 30 MITRE kuralı, STIX 2.1, YARA/Sigma, HTML rapor
├── kinedex-vm           # VmBackend trait'i (Hyper-V, QEMU, VirtualBox, DryRun)
├── kinedex-network      # İzole ağ politikası, PCAP/TLS SNI ve Host-side DNS/HTTP sinkhole
├── kinedex-orchestrator # Analiz yaşam döngüsü, SHA-256/ekran görüntüsü yönetimi, canlı event bus
├── kinedex-guest-agent  # Windows VM içinde ETW, Win32 Job, Startup/Tasks/registry/ekran yakalama ajanı
├── kinedex-cli          # Komut satırı arayüzü (`kinedex`: `analyze`, `batch`, `diff`, `rules`, `export`, `doctor`)
└── kinedex-gui          # Native masaüstü kontrol paneli (`eframe` + `wgpu` DX12, TR/EN)
```

## Öne Çıkan Özellikler (`v0.5.0`)

- **Gerçek Zamanlı Windows ETW + Win32 İzleme:** `Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client`, Startup/`System32\Tasks`/`hosts` izleme ve bırakılan ikili/betik (`.exe`, `.ps1`, `.lnk`, `.hta` vb.) SHA-256 özeti + `Winlogon`/`IFEO` kalıcılık izleme.
- **VM Periyodik Ekran Görüntüleri & Lightbox:** Guest masaüstü kareleri (`runs/<case_id>/screenshots/frame_NNN.bmp`), HTML galerisi ve GUI tam boy Lightbox modalı.
- **Saf Rust PE Derin Analiz:** `#![forbid(unsafe_code)]` ile IAT/EAT tabloları, COFF derleme zamanı, `RSDS` `.pdb` yolu, Authenticode imza kontrolü, Overlay entropi (`KDX-STAT-005`), normalize `Import Hash` ve `KDX-STAT-003` çapraz denetimi.
- **Dex Suite Korelasyonu & Dışa Aktarım:** Tek komutta `--suite` (`AsphDex` + `Banshee` + `KineDex`), toplu triyaj (`kinedex batch`), çalıştırma karşılaştırma (`kinedex diff`), kural doğrulama (`kinedex rules --validate`), Wireshark `.pcap`, `STIX 2.1`, `YARA`, `Sigma YAML`, defanged IOC ve Markdown dışa aktarımı (`kinedex export`).

## Hızlı Başlangıç

> **Güvenlik Notu:** Varsayılan backend `dry-run` olarak ayarlıdır. Hiçbir örnek dosya Host işletim sisteminde çalıştırılmaz. Gerçek zararlı analizi yalnızca izole edilmiş bir VM snapshot'ı üzerinde çalıştırılmalıdır.

```powershell
# Tüm workspace testlerini ve derlemeyi doğrula
cargo test --workspace

# Ortam, hypervisor ve MITRE kurallarını doğrula
cargo run -p kinedex-cli -- doctor
cargo run -p kinedex-cli -- rules --validate

# Dry-run simülasyonu ile VespDex uyumlu capture.json, HTML rapor ve Dex Suite çıktıları üret
cargo run -p kinedex-cli -- analyze .\Cargo.toml --backend dry-run --suite --out .\runs

# Bir klasördeki tüm örnekleri sırayla tara (batch-summary.json üretir)
cargo run -p kinedex-cli -- batch .\target\test-samples --backend dry-run --suite --out .\runs

# Tamamlanmış bir analizi STIX 2.1, YARA, Sigma, Defanged IOC veya Markdown olarak dışa aktar
cargo run -p kinedex-cli -- export .\runs\<case_id> --format yara
cargo run -p kinedex-cli -- export .\runs\<case_id> --format sigma

# İki analiz çıktısını karşılaştır
cargo run -p kinedex-cli -- diff .\runs\<case_a> .\runs\<case_b>

# Hyper-V izole switch / snapshot hazırlığını önizle
powershell -ExecutionPolicy Bypass -File .\scripts\setup-hyperv-sandbox.ps1 -DryRun

# Masaüstü GUI'yi başlat
cargo run -p kinedex-gui

# Tek parça taşınabilir Windows .exe paketi üret (target/dist/KineDex-0.5.0-windows-x64.zip)
cargo build --release --workspace
powershell -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1
```

Detaylı mimari tasarım için [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), Hyper-V izole VM kurulumu için [docs/VM_SETUP.md](docs/VM_SETUP.md) dosyasına bakın.

<p align="center">
  <img src="assets/kinedex-banner.jpg" alt="KineDex — Dynamic Malware Analysis" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2024_Edition-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platform-Windows_x64-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows x64">
  <img src="https://img.shields.io/badge/Version-1.0.0-28ff73?style=flat-square" alt="Version 1.0.0">
  <img src="https://img.shields.io/badge/License-ISC-blue?style=flat-square" alt="License: ISC">
</p>

# KineDex

**KineDex**, Windows PE zararlı yazılımlarını izole sanal makineler (Hyper-V, QEMU, VirtualBox) içinde çalıştırarak gerçek zamanlı davranışsal telemetri, ağ yakalaması, karantina artifact toplaması ve MITRE ATT&CK tespiti üreten, Rust ile geliştirilmiş modüler bir dinamik zararlı yazılım analiz sandbox orkestratörüdür.

**Dex Ekosistemi** içindeki konumu:
- **AsphDex**: Statik PE/YARA analizi ve davranış raporu korelasyonu
- **KineDex**: İzole VM orkestrasyonu, canlı çalıştırma, ağ sinkhole, karantina toplama, tespit motoru & GUI/CLI
- **VespDex**: Toplanan v1 telemetri yakalamalarını (`capture.json`) zaman çizelgesi, process ağacı ve `asphdex-behavior-report` v1 çıktısına dönüştürme
- **Banshee**: DNS ve ağ olaylarından IOC (domain/IP) çıkarımı

---

## Workspace Mimarisi

```text
crates/
├── kinedex-protocol     # Host <-> Guest IPC çerçeveleri, olay şemaları, BMP kare ve DroppedArtifact aktarımı
├── kinedex-ecosystem    # VespDex v1 Capture doğrulama ve Dex Ekosistemi (`AsphDex` / `Banshee`) köprüsü
├── kinedex-analyzer     # Saf Rust PE/.NET/Betik/İmza (`KDX-STAT-009`) analiz, Base64 dekoder, 36 MITRE kuralı, skor dağılımı, STIX/Navigator/MISP/IOC/YARA/Sigma, HTML rapor
├── kinedex-vm           # VmBackend trait'i (Hyper-V, QEMU QMP, VirtualBox, DryRun), SandboxPreset profilleri ve VM ön-kontrol
├── kinedex-network      # İzole ağ politikası, PCAP, TLS JA3/SNI, HTTP POST body, DNS A/AAAA/TXT sinkhole
├── kinedex-orchestrator # Analiz yaşam döngüsü, SHA-256 karantina yönetimi (`manifest.json`), canlı event bus & iptal
├── kinedex-guest-agent  # Windows VM içinde ETW, Win32 Job, çok formatlı betik/DLL yürütücü, WOW64/Active Setup/Logon Script kalıcılık, ekran & artifact ajanı
├── kinedex-cli          # Tehdit avı ve otomasyon CLI (`analyze`, `batch`, `search`, `diff`, `export`, `rules`, `doctor`)
└── kinedex-gui          # Native DX12 masaüstü kontrol paneli (`eframe` + `wgpu`, TR/EN, 4 tema)
```

---

## Öne Çıkan Özellikler (`v1.0.0`)

- **36 MITRE ATT&CK Kuralı, Risk Skoru Şeffaflığı (`score_breakdown`) & Statik İmza Tarayıcısı (`KDX-STAT-009`):** `KDX-DYN-030..035` ile servis/süreç sonlandırma (`taskkill`/`net stop`), COM hijacking, WOW6432/Active Setup/Logon Script kalıcılığı, PowerShell Logging/AMSI tahrifatı, `mavinject` ve WMI kalıcı abonelik kuralları; Cobalt Strike/Mimikatz/Meterpreter/Fidye Notu statik imza tespiti (`.pdb` ve temiz ikililerde sıfır yanlış pozitif) ve her kuralın puan ağırlığını gösteren HTML (`Risk Skoru Dağılımı`), Markdown ve GUI Dashboard kartları.
- **Analiz Profilleri (`SandboxPreset`), QEMU QMP Yaşam Döngüsü & Canlı VM Ön-Kontrolü:** `quick` (`15s`), `standard` (`45s`), `deep` (`120s`) ve `offline` (`10s`, ağ kapalı) profilleri; QEMU `-qmp` TCP yaşam döngüsü kapatma komutu (`qmp_capabilities` → `quit`); `kinedex doctor --backend ...` ve GUI **Intake** / **VM & Ayarlar** üzerinde canlı VM & snapshot ön-kontrolü (`verify_vm_prerequisites`).
- **Gerçek Zamanlı Windows ETW + Win32, Çok Formatlı Betik Sandbox & Genişletilmiş Kalıcılık İzleme:** `Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client` ETW sağlayıcıları (admin olmayan ortamlarda zarif geri düşüş), `.exe`/`.dll` yanında `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta` ve `.msi` örneklerini sanal makine içinde doğrudan çalıştırma, Startup/`System32\Tasks`/`hosts`/`Winlogon`/`IFEO`/`WOW6432Node`/`Active Setup`/`UserInitMprLogonScript` izleme ve bırakılan dosya SHA-256 özeti.
- **Karantinaya Alınan Artifact Toplama (`manifest.json`):** Guest VM içinde bırakılan şüpheli dosyalar boyut ve sayı sınırlarıyla (`MAX_ARTIFACT_BYTES = 2 MiB`, `MAX_ARTIFACTS_PER_RUN = 8`) Host'a aktarılır, SHA-256 doğrulamasından sonra çalıştırılamaz `.kinedex-quarantine` uzantısıyla `runs/<case_id>/artifacts/` altına kaydedilir.
- **VM Periyodik Ekran Görüntüleri & Lightbox + Kalıcı Analist Notları:** Guest masaüstü kareleri (`runs/<case_id>/screenshots/frame_NNN.bmp`), HTML/GUI galeri, tam boy Lightbox modalı ve vaka klasörüne kaydedilen kalıcı Markdown analist notları (`analyst-notes.md`).
- **Saf Rust PE, `.NET` CLR & Betik Derin Analizi (`#![forbid(unsafe_code)]`):** IAT/EAT tabloları, COFF `TimeDateStamp` & `Timestomp` anomalileri, Data Directory `[9]` TLS Directory & `[14]` `.NET CLR`, bilinen packer & `.NET` obfuscator imzaları (`KDX-STAT-007`, `KDX-STAT-008`), zararlı PowerShell/VBS/HTA betik tarayıcısı, `DanS..Rich` Rich Header (`rich_hash`), `RSDS` `.pdb` yolu, `VS_VERSION_INFO` (`PeVersionInfo`), Authenticode imza kontrolü, Overlay entropi (`KDX-STAT-005`), Anti-VM/Anti-Debug (`KDX-STAT-006`) ve normalize `Import Hash` (`KDX-STAT-003`).
- **Otomatik Base64 & PowerShell `-EncodedCommand` Çözücü:** Çalışma zamanı ve betik içi `-enc` / `-EncodedCommand` (UTF-16LE & ASCII) parametrelerini ve statik string Base64 yüklerini otomatik çözüp MITRE kurallarıyla tekrar eşleştirir.
- **Ağ Derinliği (`kinedex-network`):** Wireshark uyumlu `network.pcap`, DNS `A`/`AAAA`/`TXT` sinkhole yanıtları, TLS `ClientHello` **JA3** & SNI çıkarımı, HTTP `Host`/`User-Agent` & `POST` veri önizlemesi, **DGA** (`KDX-NET-002`), **C2 Beaconing** (`KDX-NET-003`) ve **DNS Tüneli / HTTP Veri Sızdırma** (`KDX-NET-004`) tespiti.
- **Davranışsal Etiketler, MITRE Kill-Chain & SOC Dışa Aktarımı:** Otomatik yetenek etiketleri (`ransomware`, `dropper`, `c2-network`, `exfiltration`, `persistence`, `obfuscation` vb.), MITRE Kill-Chain özeti, **ATT&CK Navigator v4.5** (`attack-layer.json`), **MISP Event JSON** (`misp-event.json`), **SOAR/SIEM IOC JSON** (`iocs.json`), **STIX 2.1**, **YARA**, **Sigma YAML**, Defanged IOC, Markdown ve `@media print` destekli etkileşimli `report.html`.
- **Tehdit Avı CLI & GUI Power-User Araçları:** `analyze --arg`, `batch`, `search`, `diff`, `rules --validate`, `export`, `doctor` komutları; GUI'de köken (`[ETW]`/`[AGENT]`/`[NET]`/`[SIM]`) filtreli Timeline, etkileşimli MITRE Taktik Matrisi, özel kural oluşturucu (`rules/custom_rules.json`), çoklu dosya kuyruğu ve **Run Diff** karşılaştırması.

---

## Hızlı Başlangıç

> **Güvenlik Notu:** Varsayılan backend `dry-run` olarak ayarlıdır. Hiçbir örnek dosya Host işletim sisteminde çalıştırılmaz. Gerçek zararlı yazılım analizi yalnızca izole edilmiş bir VM snapshot'ı üzerinde çalıştırılmalıdır.

```powershell
# Tüm workspace testlerini, Clippy denetimini ve release derlemesini çalıştır
cargo test --workspace; if ($LASTEXITCODE -eq 0) { cargo build --release --workspace }

# Ortam, hypervisor ve 36 gömülü MITRE kuralını doğrula (opsiyonel canlı VM ön-kontrolü ile)
.\target\release\kinedex.exe doctor
.\target\release\kinedex.exe doctor --backend hyperv --vm kinedex-win11-sandbox --snapshot clean-base
.\target\release\kinedex.exe rules --validate

# Tek bir örneği profil + özel argümanlarla dry-run simülasyonunda analiz et (--suite ile Dex Suite korelasyonu dahil)
.\target\release\kinedex.exe analyze .\Cargo.toml --profile standard --arg /silent --backend dry-run --suite --out .\runs

# Bir klasördeki tüm örnekleri hızlı profille toplu tara (batch-summary.json üretir)
.\target\release\kinedex.exe batch .\target\test-samples --profile quick --backend dry-run --suite --out .\runs

# Arşivlenmiş analizler arasında tehdit avı araması yap
.\target\release\kinedex.exe search .\runs --tag dropper --min-risk 50

# Tamamlanmış bir vakayı STIX 2.1, ATT&CK Navigator, MISP, IOC JSON, YARA, Sigma, Defanged veya Markdown olarak dışa aktar
.\target\release\kinedex.exe export .\runs\<case_id> --format navigator
.\target\release\kinedex.exe export .\runs\<case_id> --format misp
.\target\release\kinedex.exe export .\runs\<case_id> --format iocs
.\target\release\kinedex.exe export .\runs\<case_id> --format yara
.\target\release\kinedex.exe export .\runs\<case_id> --format sigma

# İki analiz çıktısını karşılaştır (risk farkı, ImpHash, yeni kural ve IOC'ler)
.\target\release\kinedex.exe diff .\runs\<case_a> .\runs\<case_b>

# Hyper-V izole switch / snapshot hazırlığını önizle
powershell -ExecutionPolicy Bypass -File .\scripts\setup-hyperv-sandbox.ps1 -DryRun

# Masaüstü GUI'yi başlat
.\target\release\kinedex-gui.exe

# Taşınabilir Windows x64 release arşivi üret (target/dist/KineDex-1.0.0-windows-x64.zip)
powershell -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1
```

---

## Ek Belgeler

- Mimari Tasarım & IPC Protokolü: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- İzole Hyper-V VM Kurulumu: [docs/VM_SETUP.md](docs/VM_SETUP.md)
- Yol Haritası & Sürüm Geçmişi: [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md)
- Güvenlik Politikası: [SECURITY.md](SECURITY.md)

## Lisans

Bu proje **ISC License** kapsamında lisanslanmıştır. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.  
`Copyright (c) 2026 Eren Erdoğan (dRafaleD)`

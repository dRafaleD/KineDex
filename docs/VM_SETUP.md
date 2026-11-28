# KineDex İzole VM Sandbox Kurulum Rehberi (Hyper-V)

Bu rehber, gerçek zararlı yazılım örneklerini Host işletim sistemini riske atmadan **Hyper-V** üzerinde çalıştırmak için izole sanal makine (VM) ve `clean-base` snapshot kurulumunu açıklar.

## 1. İzole Sanal Ağ (Internal Switch) Oluşturma

Zararlı yazılımın internete veya ev/ofis ağınıza erişmesini engellemek için yalnızca Host ↔ VM arasında çalışan bir **Internal** sanal anahtar oluşturun (yönetici PowerShell):

```powershell
New-VMSwitch -Name "KineDex-Isolated" -SwitchType Internal
New-NetIPAddress -IPAddress 192.168.56.1 -PrefixLength 24 -InterfaceAlias "vEthernet (KineDex-Isolated)"
```

> **Kritik:** Bu switch'e NAT veya Default Switch köprüsü **bağlamayın**. Dış DNS/HTTP isteklerini Host üzerinde `kinedex-network` sinkhole karşılar.

## 2. Sandbox VM Hazırlama

1. Hyper-V Manager'da `kinedex-win11-sandbox` adında bir Windows 10/11 VM oluşturun ve ağ kartını **`KineDex-Isolated`** switch'ine bağlayın.
2. VM içinde statik IP verin: `192.168.56.10 / 24`, DNS sunucusu olarak `192.168.56.1` (Host sinkhole) tanımlayın.
3. Host üzerinde `cargo build --release -p kinedex-guest-agent` ile `target\release\kinedex-agent.exe` dosyasını derleyip VM içine (`C:\KineDex\kinedex-agent.exe`) kopyalayın.
4. VM içinde açılışta otomatik bağlanması için Zamanlanmış Görev (Scheduled Task) ekleyin:
   ```cmd
   C:\KineDex\kinedex-agent.exe --host 192.168.56.1:9440 --i-am-inside-isolated-vm
   ```
5. Windows Defender/Real-time Protection'ı **yalnızca VM içinde** kapatıp VM temiz haldeyken Hyper-V üzerinden **`clean-base`** isimli bir Checkpoint (Snapshot) alın.

## 3. Otomatik Kurulum Betiği, Ön-Kontrol ve Analiz Çalıştırma

Hyper-V anahtarını ve snapshot durumunu otomatik doğrulamak/kurmak için:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-hyperv-sandbox.ps1 -DryRun
```

Canlı VM & snapshot ön-kontrolü (`Hyper-V`, `QEMU` veya `VirtualBox`):
```powershell
.\target\release\kinedex.exe doctor --backend hyperv --vm kinedex-win11-sandbox --snapshot clean-base
```

Host üzerinden analiz (Hyper-V — `--listen` Host IP'sinden DNS `:53`, HTTP `:80`, TLS `:443` ve `sinkhole_ip` otomatik yapılandırılır, istenirse `--dns-listen` / `--http-listen` / `--tls-listen` / `--sinkhole-ip` ile özelleştirilebilir):
```powershell
.\target\release\kinedex.exe analyze .\ornek.exe `
  --backend hyperv `
  --profile standard `
  --vm kinedex-win11-sandbox `
  --snapshot clean-base `
  --listen 192.168.56.1:9440 `
  --vespdex
```

## 4. QEMU (`guestfwd`, `-snapshot` Overlay & QMP Yaşam Döngüsü) Seçeneği

QEMU backend'i kullanırken `qemu-img snapshot -a clean-base <disk.qcow2>` ile temiz duruma döner ve ağ izolasyonu için `-netdev user,id=net0,restrict=on` etkinleştirilir. Orkestratör oturum başlangıcında QEMU konuğu (`10.0.2.2`) ile Host arasında otomatik olarak yalnızca **Agent (`9440`)**, **HTTP (`80`)** ve **TLS (`443`)** `guestfwd` kanallarını açar (harici internet trafiği tamamen kapalı kalır). VM içinde `kinedex-agent.exe` şu parametrelerle başlatılabilir:

```cmd
C:\KineDex\kinedex-agent.exe --host 10.0.2.2:9440 --i-am-inside-isolated-vm
```

`--qemu-overlay` bayrağı (veya GUI **VM & Ayarlar** -> *QEMU Geçici Disk Overlay*) seçildiğinde QEMU `-snapshot` modunda açılır ve ana `.qcow2` diski hiç değiştirilmeden geçici overlay üzerinde çalışır. `--qemu-qmp 127.0.0.1:4444` verildiğinde ise analiz sonunda QMP `quit` komutuyla VM düzenli kapatılır. `kinedex doctor --backend hyperv|qemu|vbox` ön-kontrolü ayrıca Hyper-V sanal anahtarlarının **`Internal`** tipte ve VirtualBox ağ kartlarının **`hostonly`/`intnet`** modunda olduğunu zorunlu kılar.

```powershell
.\target\release\kinedex.exe doctor --backend qemu --qemu-disk C:\vms\win11-sandbox.qcow2 --qemu-qmp 127.0.0.1:4444 --qemu-overlay
.\target\release\kinedex.exe analyze .\ornek.exe --backend qemu --profile quick --qemu-disk C:\vms\win11-sandbox.qcow2 --qemu-qmp 127.0.0.1:4444 --qemu-overlay
```

Analiz bittiğinde veya zaman aşımına uğradığında KineDex VM'i kapatır ve otomatik olarak `clean-base` snapshot'ına geri döner.

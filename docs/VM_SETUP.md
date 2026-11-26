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

## 4. QEMU (.qcow2 + QMP Yaşam Döngüsü) Seçeneği

QEMU backend'i kullanırken `qemu-img snapshot -a clean-base <disk.qcow2>` ile temiz duruma döner ve opsiyonel `--qemu-qmp 127.0.0.1:4444` verildiğinde VM'i `-qmp tcp:127.0.0.1:4444,server,nowait` ile başlatıp analiz sonunda QMP `quit` komutuyla düzenli kapatır (`restrict=on` izole kullanıcı ağı aktif).

```powershell
.\target\release\kinedex.exe doctor --backend qemu --qemu-disk C:\vms\win11-sandbox.qcow2 --qemu-qmp 127.0.0.1:4444
.\target\release\kinedex.exe analyze .\ornek.exe --backend qemu --profile quick --qemu-disk C:\vms\win11-sandbox.qcow2 --qemu-qmp 127.0.0.1:4444
```

Analiz bittiğinde veya zaman aşımına uğradığında KineDex VM'i kapatır ve otomatik olarak `clean-base` snapshot'ına geri döner.

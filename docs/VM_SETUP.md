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

## 3. Analiz Çalıştırma

Host üzerinden:
```powershell
cargo run -p kinedex-cli -- analyze .\ornek.exe `
  --backend hyperv `
  --vm kinedex-win11-sandbox `
  --snapshot clean-base `
  --listen 192.168.56.1:9440 `
  --timeout 60 `
  --vespdex
```

Analiz bittiğinde veya zaman aşımına uğradığında KineDex VM'i zorla kapatır ve otomatik olarak `clean-base` snapshot'ına geri döner.

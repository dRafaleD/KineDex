[CmdletBinding()]
param(
    [string] $SwitchName = 'KineDex-Isolated',
    [string] $HostIp = '192.168.56.1',
    [int] $PrefixLength = 24,
    [string] $VmName = 'kinedex-win11-sandbox',
    [string] $SnapshotName = 'clean-base',
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'

$ifAlias = "vEthernet ($SwitchName)"
$plannedCommands = @(
    "New-VMSwitch -Name '$SwitchName' -SwitchType Internal",
    "New-NetIPAddress -InterfaceAlias '$ifAlias' -IPAddress '$HostIp' -PrefixLength $PrefixLength",
    "Get-VMNetworkAdapter -VMName '$VmName' | Connect-VMNetworkAdapter -SwitchName '$SwitchName'",
    "Checkpoint-VM -Name '$VmName' -SnapshotName '$SnapshotName'"
)

if ($DryRun) {
    Write-Output '[DryRun] Planned Hyper-V isolated sandbox setup steps (no system changes applied):'
    foreach ($cmd in $plannedCommands) {
        Write-Output "  > $cmd"
    }
    Write-Output "[DryRun] Guest setup reminder: assign static IP in $HostIp/$PrefixLength (e.g. 192.168.56.20), DNS = $HostIp, install kinedex-agent.exe, then create snapshot '$SnapshotName'."
    exit 0
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges are required to configure Hyper-V switches and host networking. Re-run PowerShell as Administrator or pass -DryRun.'
}

Import-Module Hyper-V -ErrorAction SilentlyContinue
if (-not (Get-Command New-VMSwitch -ErrorAction SilentlyContinue)) {
    throw 'Hyper-V PowerShell module (New-VMSwitch) is not available. Enable the Hyper-V feature and management tools first.'
}

$switch = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
if ($null -eq $switch) {
    Write-Output "Creating isolated internal VMSwitch '$SwitchName' (no external/NAT routing)..."
    New-VMSwitch -Name $SwitchName -SwitchType Internal | Out-Null
} elseif ($switch.SwitchType -ne 'Internal') {
    throw "Existing VMSwitch '$SwitchName' has type '$($switch.SwitchType)'. Refusing to use a non-Internal switch for malware isolation."
} else {
    Write-Output "Reusing existing internal VMSwitch '$SwitchName'."
}

Start-Sleep -Seconds 1
$existingIp = Get-NetIPAddress -InterfaceAlias $ifAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -eq $HostIp }
if ($null -eq $existingIp) {
    $staleIps = Get-NetIPAddress -InterfaceAlias $ifAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.PrefixOrigin -ne 'WellKnown' }
    foreach ($old in $staleIps) {
        Remove-NetIPAddress -InterfaceAlias $ifAlias -IPAddress $old.IPAddress -Confirm:$false -ErrorAction SilentlyContinue
    }
    Write-Output "Assigning static host sinkhole IP $HostIp/$PrefixLength to '$ifAlias'..."
    New-NetIPAddress -InterfaceAlias $ifAlias -IPAddress $HostIp -PrefixLength $PrefixLength | Out-Null
} else {
    Write-Output "Host IP $HostIp/$PrefixLength is already configured on '$ifAlias'."
}

$vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
if ($null -ne $vm) {
    Write-Output "Attaching VM '$VmName' network adapter(s) to '$SwitchName'..."
    Get-VMNetworkAdapter -VMName $VmName | Connect-VMNetworkAdapter -SwitchName $SwitchName
    $snap = Get-VMSnapshot -VMName $VmName -Name $SnapshotName -ErrorAction SilentlyContinue
    if ($null -eq $snap) {
        Write-Warning "Snapshot '$SnapshotName' not found on VM '$VmName'. After installing kinedex-agent.exe inside the guest, run:"
        Write-Output "  Checkpoint-VM -Name '$VmName' -SnapshotName '$SnapshotName'"
    } else {
        Write-Output "Snapshot '$SnapshotName' verified on VM '$VmName'."
    }
} else {
    Write-Warning "VM '$VmName' was not found yet. Once created, attach it to '$SwitchName', configure guest IP in $HostIp/$PrefixLength (DNS -> $HostIp), install kinedex-agent.exe, and run:"
    Write-Output "  Checkpoint-VM -Name '$VmName' -SnapshotName '$SnapshotName'"
}

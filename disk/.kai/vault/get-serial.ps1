param([string]$DriveLetter = "D")
try {
    $ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='${DriveLetter}:'"
    if ($ld) {
        $pt = Get-CimAssociatedInstance $ld -ResultClassName Win32_DiskPartition
        $dk = Get-CimAssociatedInstance $pt[0] -ResultClassName Win32_DiskDrive
        $s = $dk.SerialNumber.Trim()
        if ($s) { Write-Output "HW:$s"; exit 0 }
    }
} catch {}
try {
    $v = cmd /c "vol ${DriveLetter}:" 2>$null
    if ($v -match '([A-F0-9]{4}-[A-F0-9]{4})') {
        Write-Output "VOL:$($Matches[1])"
        exit 0
    }
} catch {}
Write-Error "Cannot read drive identity"
exit 2

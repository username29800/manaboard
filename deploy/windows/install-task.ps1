# manaboard 를 Windows 시작 시 자동 실행되도록 작업 스케줄러에 등록한다(관리자 PowerShell 에서 실행).
#
# Go 표준 라이브러리에는 Windows 서비스 제어(SCM) API 가 없어(golang.org/x/sys 금지) 서비스 대신 작업 스케줄러를 쓴다.
# 작업은 전용 로컬 계정으로, 로그온 여부와 관계없이 실행된다. 패스프레이즈 파일은 그 계정만 읽을 수 있게 ACL 을 건다.
#
# 사용 예:
#   .\install-task.ps1 -Exe C:\manaboard\manaboard.exe -Config C:\manaboard\manaboard.conf `
#       -PassphraseFile C:\manaboard\secret\keyring.passphrase -Account manaboard-svc
param(
    [Parameter(Mandatory)] [string] $Exe,
    [Parameter(Mandatory)] [string] $Config,
    [Parameter(Mandatory)] [string] $PassphraseFile,
    [Parameter(Mandatory)] [string] $Account,
    [string] $TaskName = "manaboard"
)
$ErrorActionPreference = "Stop"

foreach ($p in @($Exe, $Config, $PassphraseFile)) {
    if (-not (Test-Path $p)) { throw "없는 파일: $p" }
}

# 패스프레이즈 파일: 상속 끊고 전용 계정과 SYSTEM, Administrators 만 읽기
icacls $PassphraseFile /inheritance:r /grant:r "${Account}:(R)" "SYSTEM:(R)" "Administrators:(F)" | Out-Null

$cred = Get-Credential -UserName $Account -Message "작업을 실행할 계정($Account)의 암호"
$action = New-ScheduledTaskAction -Execute $Exe -Argument "-config `"$Config`" -passphrase-file `"$PassphraseFile`"" -WorkingDirectory (Split-Path $Exe)
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -User $cred.UserName -Password $cred.GetNetworkCredential().Password -RunLevel Limited -Force | Out-Null
Write-Host "등록했습니다. 지금 시작: Start-ScheduledTask -TaskName $TaskName"

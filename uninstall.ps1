$ErrorActionPreference='SilentlyContinue'
$desktop=[Environment]::GetFolderPath('DesktopDirectory')
$sm=Join-Path ([Environment]::GetFolderPath('StartMenu')) 'Programs'
Remove-Item (Join-Path $desktop 'Momy Chat.lnk') -Force
Remove-Item (Join-Path $sm 'Momy Chat.lnk') -Force
$root='C:\Users\гриффит\AppData\Local\MomyChat'
Write-Host 'Удаление Momy Chat...'
Get-ChildItem $root -Force | Where-Object { $_.Name -ne 'data' } | Remove-Item -Recurse -Force
Write-Host 'Готово. Папка data сохранена, если была.'

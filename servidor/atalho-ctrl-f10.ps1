<#
  Instala o atalho Ctrl+F10 do InstalaTLS-Servidor (rodar uma vez no servidor).

  Uso (Win+R ou PowerShell):
    powershell -NoP -EP Bypass -C "[Net.ServicePointManager]::SecurityProtocol=3072;iex (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/robertaobolivia-sudo/TLS/main/servidor/atalho-ctrl-f10.ps1')"

  Cria:
    C:\InstalaTLS\Abrir-InstalaTLS.ps1   baixa a versao mais nova e abre o InstalaTLS-Servidor
    C:\InstalaTLS\pdvs.txt               lista de PDVs da loja (abre no Bloco de Notas)
    Area de Trabalho\InstalaTLS Servidor.lnk  com a tecla Ctrl+F10
#>
$ErrorActionPreference = 'Stop'
$Pasta = 'C:\InstalaTLS'
$Url   = 'https://raw.githubusercontent.com/robertaobolivia-sudo/TLS/main/servidor'

if (-not (Test-Path -LiteralPath $Pasta)) { [void](New-Item -ItemType Directory -Path $Pasta -Force) }

$abrir = @'
# Abre o InstalaTLS-Servidor (atalho Ctrl+F10). Baixa a versao mais nova do
# GitHub; sem internet, usa a ultima copia baixada.
$ErrorActionPreference = 'Stop'
$Pasta = 'C:\InstalaTLS'
$Url   = 'https://raw.githubusercontent.com/robertaobolivia-sudo/TLS/main/servidor'
try { $Host.UI.RawUI.WindowTitle = 'InstalaTLS - Servidor' } catch { }
[Net.ServicePointManager]::SecurityProtocol = 3072
$wc = New-Object Net.WebClient
foreach ($a in @('TLS-Massa.ps1', 'InstalaTLS-Servidor.ps1')) {
    $dest = Join-Path $Pasta $a
    try {
        $wc.DownloadFile(('{0}/{1}?t={2}' -f $Url, $a, [DateTime]::Now.Ticks), $dest + '.novo')
        Move-Item -LiteralPath ($dest + '.novo') -Destination $dest -Force
    } catch {
        if (Test-Path -LiteralPath $dest) { Write-Host ('  Sem internet: usando a cópia local de ' + $a) -ForegroundColor Yellow }
        else { Write-Host ('  Não foi possível baixar ' + $a + ': ' + $_.Exception.Message) -ForegroundColor Red; return }
    }
}
$lista = Join-Path $Pasta 'pdvs.txt'
$temPdv = (Test-Path -LiteralPath $lista) -and (@(Get-Content -LiteralPath $lista | Where-Object { ($_ -replace '#.*$', '').Trim() }).Count -gt 0)
if (-not $temPdv) {
    Write-Host '  Preencha a lista de PDVs (um IP por linha), salve e aperte Ctrl+F10 de novo.' -ForegroundColor Yellow
    Start-Process notepad.exe -ArgumentList ('"{0}"' -f $lista)
    return
}
& (Join-Path $Pasta 'InstalaTLS-Servidor.ps1') -ListaPdvs $lista -ScriptTls (Join-Path $Pasta 'TLS-Massa.ps1')
'@
[IO.File]::WriteAllText((Join-Path $Pasta 'Abrir-InstalaTLS.ps1'), $abrir, (New-Object Text.UTF8Encoding($true)))

$lista = Join-Path $Pasta 'pdvs.txt'
if (-not (Test-Path -LiteralPath $lista)) {
    $modelo = "# Um PDV por linha: IP ou nome do computador. Texto depois de # e ignorado.`r`n# O numero do caixa e lido do proprio PDV (IntegracaoDB.ini).`r`n# 192.168.1.21   # caixa 1`r`n# 192.168.1.22   # caixa 2`r`n"
    [IO.File]::WriteAllText($lista, $modelo, (New-Object Text.ASCIIEncoding))
}

$ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
$lnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'InstalaTLS Servidor.lnk'
$sh = New-Object -ComObject WScript.Shell
$s = $sh.CreateShortcut($lnk)
$s.TargetPath = $ps
$s.Arguments = ('-NoProfile -ExecutionPolicy Bypass -NoExit -File "{0}"' -f (Join-Path $Pasta 'Abrir-InstalaTLS.ps1'))
$s.WorkingDirectory = $Pasta
$s.Hotkey = 'Ctrl+F10'
$s.Description = 'InstalaTLS - instala o TLS nos PDVs pela rede'
$s.IconLocation = $ps + ',0'
$s.Save()

Write-Host ''
Write-Host '  Atalho criado: Ctrl+F10 (InstalaTLS Servidor na Área de Trabalho).' -ForegroundColor Green
Write-Host ('  Lista de PDVs: ' + $lista) -ForegroundColor Gray
Write-Host '  Abrindo a lista para preencher...' -ForegroundColor Gray
Start-Process notepad.exe -ArgumentList ('"{0}"' -f $lista)

<#
  InstalaTLS-Servidor - instala o TLS (Fiserv) nos PDVs Windows a partir do servidor.

  Uso (no servidor, PowerShell como administrador):
      powershell -NoProfile -ExecutionPolicy Bypass -File InstalaTLS-Servidor.ps1

  Precisa, na mesma pasta:
      TLS-Massa.ps1 (InstalaTLS com o modo em massa)
      pdvs.txt   (um IP ou nome de PDV por linha; # = comentario)

  Fluxo:
      1. pede o usuario administrador dos PDVs (o mesmo em todos)
      2. pede UM token TLS (vale para todos os caixas escolhidos)
      3. confere cada PDV: acesso, numero do caixa, TLS atual, Checkout aberto
      4. voce escolhe os caixas e confirma um por um
      5. em cada caixa: fecha o Checkout, grava o token (pdvtls + CONFITLS.INI),
         prepara o ambiente, testa a comunicacao (funcao 110 da CliSiTef),
         volta ao anterior se falhar e reinicia o Windows (o Checkout volta
         sozinho pelo inicio automatico)
      6. relatorio .csv na pasta do script

  Acesso remoto: compartilhamento C$ (copia de arquivos) + WMI (executa).
  Portas: SMB 445 e RPC 135 + dinamicas liberadas no firewall dos PDVs.
#>
param(
    [string]$ListaPdvs = '',
    [string]$ScriptTls = '',
    [int]$TimeoutMin = 6
)

$ErrorActionPreference = 'Stop'
$Base = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $ListaPdvs) { $ListaPdvs = Join-Path $Base 'pdvs.txt' }
if (-not $ScriptTls) { $ScriptTls = Join-Path $Base 'TLS-Massa.ps1' }
$TOKEN_REGEX = '^[0-9]{4}(-[0-9]{4}){3}$'
$PASTA_PDV   = 'checkout\InstalaTLS'

# ---------------------------------------------------------------- tela

function Write-Cor([string]$t, [string]$c) { if (-not $c) { $c = 'White' }; Write-Host $t -ForegroundColor $c }
function Read-Texto([string]$r) { Write-Host ('  ' + $r + ' ') -NoNewline -ForegroundColor Cyan; return [string](Read-Host) }

function Get-Mascara([string]$v) {
    if (-not $v -or $v.Length -le 4) { return '****' }
    return $v.Substring(0, 2) + '****' + $v.Substring($v.Length - 2)
}

# "1,3-5" -> 1,3,4,5 | "T" -> todos
function Get-Selecao([string]$txt, [int]$max) {
    $txt = $txt.Trim().ToUpper()
    if ($txt -eq 'T' -or $txt -eq 'TODOS') { return @(1..$max) }
    $r = @()
    foreach ($p in ($txt -split '[,; ]+')) {
        if (-not $p) { continue }
        if ($p -match '^(\d+)-(\d+)$') { $r += ([int]$matches[1])..([int]$matches[2]) }
        elseif ($p -match '^\d+$') { $r += [int]$p }
    }
    return @($r | Where-Object { $_ -ge 1 -and $_ -le $max } | Select-Object -Unique)
}

# ---------------------------------------------------------------- acesso

function Test-Local([string]$alvo) {
    $a = $alvo.ToLower()
    return ($a -eq 'localhost' -or $a -eq '127.0.0.1' -or $a -eq '.' -or $a -eq $env:COMPUTERNAME.ToLower())
}

function Get-Raiz([string]$alvo) {
    if (Test-Local $alvo) { return 'C:' }
    return ('\\{0}\C$' -f $alvo)
}

# Abre a sessao SMB com o C$ do PDV usando a credencial informada.
function Open-Pdv([string]$alvo) {
    if (Test-Local $alvo) { return }
    $raiz = Get-Raiz $alvo
    if (Test-Path -LiteralPath $raiz) { return }
    try {
        $n = 'PDV' + (($alvo -replace '[^0-9A-Za-z]', '') + '').ToUpper()
        if (Get-PSDrive -Name $n -ErrorAction SilentlyContinue) { Remove-PSDrive -Name $n -Force }
        [void](New-PSDrive -Name $n -PSProvider FileSystem -Root $raiz -Credential $script:Cred -Scope Script)
    } catch {
        # PowerShell 2.0: New-PSDrive nao aceita credencial -> net use.
        $nc = $script:Cred.GetNetworkCredential()
        $u = $nc.UserName; if ($nc.Domain) { $u = $nc.Domain + '\' + $u }
        & net.exe use $raiz $nc.Password ('/user:' + $u) /persistent:no 2>&1 | Out-Null
    }
    if (-not (Test-Path -LiteralPath $raiz)) { throw ('sem acesso a ' + $raiz) }
}

function Get-WmiArgs([string]$alvo) {
    $a = @{ ComputerName = $alvo }
    if (-not (Test-Local $alvo)) { $a.Credential = $script:Cred }
    return $a
}

function Get-Inventario([string]$alvo) {
    $i = New-Object PSObject -Property @{
        Alvo = $alvo; Acesso = $false; Caixa = ''; Tls = ''; Checkout = ''; Erro = ''; PsExe = ''
    }
    try {
        Open-Pdv $alvo
        $raiz = Get-Raiz $alvo
        $ini = Join-Path $raiz 'checkout\IntegracaoDB.ini'
        if (-not (Test-Path -LiteralPath $ini)) { throw 'C:\checkout\IntegracaoDB.ini não encontrado' }
        $l = @(Get-Content -LiteralPath $ini)
        if ($l.Count -ge 6) { $i.Caixa = ($l[5] -replace '[^0-9]', '') }
        $ps32 = Join-Path $raiz 'Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
        if (Test-Path -LiteralPath $ps32) { $i.PsExe = 'C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe' }
        else { $i.PsExe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }

        $conf = Join-Path $raiz 'checkout\CONFITLS.INI'
        $ok = Join-Path $raiz 'checkout\InstalaTLS.ok'
        if (Test-Path -LiteralPath $ok) { $i.Tls = 'TLS testado' }
        elseif (Test-Path -LiteralPath $conf) { $i.Tls = 'TLS (não testado)' }
        else { $i.Tls = 'GSurf' }

        $wa = Get-WmiArgs $alvo
        $p = @(Get-WmiObject -Class Win32_Process -Filter "Name='Checkout.exe'" @wa)
        if ($p.Count -gt 0) { $i.Checkout = 'ABERTO' } else { $i.Checkout = 'fechado' }
        $i.Acesso = $true
    } catch {
        $i.Erro = $_.Exception.Message
    }
    return $i
}

# ---------------------------------------------------------------- instalacao

function Invoke-InstalaPdv($inv) {
    $raiz = Get-Raiz $inv.Alvo
    $pasta = Join-Path $raiz $PASTA_PDV
    $status = Join-Path $raiz 'checkout\InstalaTLS.status'
    $tokArq = Join-Path $pasta 'token.txt'
    $res = New-Object PSObject -Property @{
        Alvo = $inv.Alvo; Caixa = $inv.Caixa; Resultado = ''; Codigo = ''; Mensagem = ''; Hora = (Get-Date -Format 'HH:mm:ss')
    }
    try {
        if (-not (Test-Path -LiteralPath $pasta)) { [void](New-Item -ItemType Directory -Path $pasta -Force) }
        Copy-Item -LiteralPath $ScriptTls -Destination (Join-Path $pasta 'TLS-Massa.ps1') -Force
        Set-Content -LiteralPath $tokArq -Value $script:Token -Encoding ASCII

        $antes = $null
        if (Test-Path -LiteralPath $status) { $antes = (Get-Item -LiteralPath $status).LastWriteTimeUtc }

        $dirPdv = 'C:\' + $PASTA_PDV
        $cmd = '"{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}\TLS-Massa.ps1" -Auto -TokenArquivo "{1}\token.txt" -FecharCheckout -Reiniciar' -f $inv.PsExe, $dirPdv
        $wa = Get-WmiArgs $inv.Alvo
        $r = Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList $cmd @wa
        if ($r.ReturnValue -ne 0) { throw ('o PDV recusou iniciar o script (WMI {0})' -f $r.ReturnValue) }

        Write-Host '  Instalando' -NoNewline -ForegroundColor Cyan
        $fim = (Get-Date).AddMinutes($TimeoutMin)
        $linha = ''
        while ((Get-Date) -lt $fim) {
            Start-Sleep -Seconds 3
            Write-Host '.' -NoNewline -ForegroundColor Cyan
            try {
                if (Test-Path -LiteralPath $status) {
                    $t = (Get-Item -LiteralPath $status).LastWriteTimeUtc
                    if ($null -eq $antes -or $t -gt $antes) {
                        Start-Sleep -Milliseconds 500
                        $linha = [string](@(Get-Content -LiteralPath $status)[0])
                        break
                    }
                }
            } catch { }
        }
        Write-Host ''
        if (-not $linha) {
            $res.Resultado = 'SEM_RESPOSTA'
            $res.Mensagem = ('Sem resultado em {0} min. Veja C:\checkout\InstalaTLS.log no PDV.' -f $TimeoutMin)
        } else {
            # data|RESULTADO|codigo|caixa=N|mensagem
            $p = $linha.Split('|')
            $res.Resultado = $p[1]; $res.Codigo = $p[2]
            if ($p.Count -gt 4) { $res.Mensagem = (($p[4..($p.Count - 1)]) -join ' | ') }
        }
    } catch {
        $res.Resultado = 'ERRO_SERVIDOR'
        $res.Mensagem = $_.Exception.Message
    } finally {
        # O PDV apaga o token ao ler; se nao chegou a ler, apaga aqui.
        try { if (Test-Path -LiteralPath $tokArq) { Remove-Item -LiteralPath $tokArq -Force } } catch { }
    }
    return $res
}

# ---------------------------------------------------------------- main

Write-Host ''
Write-Host ' InstalaTLS - Servidor (instalação nos PDVs pela rede) ' -BackgroundColor Blue -ForegroundColor White
if (-not (Test-Path -LiteralPath $ScriptTls)) { Write-Cor ('TLS-Massa.ps1 não encontrado: ' + $ScriptTls) Red; exit 1 }
if (-not (Select-String -Path $ScriptTls -SimpleMatch -Pattern 'TokenArquivo' -Quiet)) { Write-Cor 'Este TLS-Massa.ps1 não tem o modo em massa (-TokenArquivo).' Red; exit 1 }
if (-not (Test-Path -LiteralPath $ListaPdvs)) {
    Write-Cor ('Crie a lista de PDVs em ' + $ListaPdvs + ' (um IP ou nome por linha).') Red
    exit 1
}
$alvos = @(Get-Content -LiteralPath $ListaPdvs | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ } | ForEach-Object { ($_ -split '[;\s]')[0] } | Select-Object -Unique)
if ($alvos.Count -eq 0) { Write-Cor 'A lista de PDVs está vazia.' Red; exit 1 }

Write-Cor ''
Write-Cor '  Usuário administrador dos PDVs (o mesmo em todos):' Gray
$script:Cred = $null
if ($PSVersionTable.PSVersion.Major -ge 3) { try { $script:Cred = Get-Credential -Message 'Administrador dos PDVs' } catch { } }
else { try { $script:Cred = Get-Credential } catch { } }
if (-not $script:Cred) { Write-Cor 'Cancelado.' Yellow; exit 1 }

while ($true) {
    $t = (Read-Texto 'Token TLS para os caixas (0000-0000-0000-0000):') -replace '\s', ''
    if ($t -match $TOKEN_REGEX) { $script:Token = $t; break }
    Write-Cor '  Token inválido.' Red
}

Write-Cor ''
Write-Cor ('  Conferindo {0} PDV(s)...' -f $alvos.Count) Gray
$inv = @()
foreach ($a in $alvos) { Write-Host ('   ' + $a) -ForegroundColor DarkGray; $inv += (Get-Inventario $a) }

Write-Cor ''
for ($n = 0; $n -lt $inv.Count; $n++) {
    $x = $inv[$n]
    if ($x.Acesso) {
        $c = 'White'; if ($x.Checkout -eq 'ABERTO') { $c = 'Yellow' }
        Write-Cor ('  {0,2}) {1,-16} caixa {2,-4} {3,-18} Checkout {4}' -f ($n + 1), $x.Alvo, $x.Caixa, $x.Tls, $x.Checkout) $c
    } else {
        Write-Cor ('  {0,2}) {1,-16} SEM ACESSO: {2}' -f ($n + 1), $x.Alvo, $x.Erro) Red
    }
}

Write-Cor ''
$sel = Get-Selecao (Read-Texto 'Quais instalar? (ex.: 1,3-5 ou T = todos; Enter = sair)') $inv.Count
if ($sel.Count -eq 0) { Write-Cor '  Nada escolhido.' Yellow; exit 0 }

$resultados = @()
foreach ($k in $sel) {
    $x = $inv[$k - 1]
    Write-Cor ''
    Write-Host (' Caixa {0} ({1}) ' -f $x.Caixa, $x.Alvo) -BackgroundColor DarkCyan -ForegroundColor White
    if (-not $x.Acesso) { Write-Cor ('  Pulado: sem acesso ({0})' -f $x.Erro) Red; continue }
    $x = Get-Inventario $x.Alvo   # estado atualizado (Checkout pode ter aberto)
    Write-Cor ('  TLS atual: {0} | Checkout: {1}' -f $x.Tls, $x.Checkout)
    if ($x.Checkout -eq 'ABERTO') { Write-Cor '  ATENÇÃO: o Checkout será fechado. Venda em andamento será perdida.' Yellow }
    Write-Cor '  O PDV reinicia no fim (o Checkout volta sozinho).' Gray
    $r = (Read-Texto '[S] instalar  [N] pular  [P] parar:').Trim().ToUpper()
    if ($r -eq 'P') { break }
    if ($r -ne 'S') { Write-Cor '  Pulado.' Gray; continue }

    $res = Invoke-InstalaPdv $x
    $c = 'Red'
    if ($res.Resultado -eq 'OK' -or $res.Resultado -eq 'JA_INSTALADO') { $c = 'Green' }
    Write-Cor ('  {0}: {1}' -f $res.Resultado, $res.Mensagem) $c
    $resultados += $res
}

$script:Token = $null
if ($resultados.Count -gt 0) {
    $csv = Join-Path $Base ('InstalaTLS-Servidor_{0}.csv' -f (Get-Date -Format 'yyyyMMdd_HHmm'))
    $resultados | Select-Object Hora, Alvo, Caixa, Resultado, Codigo, Mensagem | Export-Csv -LiteralPath $csv -NoTypeInformation -Delimiter ';' -Encoding UTF8
    Write-Cor ''
    Write-Cor ('  Relatório: ' + $csv) Gray
}
Write-Cor ''
Write-Cor ('  Token usado: ' + (Get-Mascara $t)) DarkGray

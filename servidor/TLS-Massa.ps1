<#
  InstalaTLS - PDV Windows (Checkout.exe + CliSiTef32I.dll)
  Mesmo fluxo do TLS.sh do PDV Linux:
    login (HIPCOM/LOG + senha do dia) -> coleta dados do PDV -> snapshot ->
    token novo ou teste do atual -> grava pdvtls + CONFITLS.INI -> teste real
    de comunicacao (funcao 110 da CliSiTef) -> rollback em falha -> opcao de
    voltar para GSurf -> log opcional.

  Diferencas do Linux (o PDV Windows funciona de outro jeito):
    - Modo TLS = CONFITLS.INI presente em C:\checkout; GSurf = ausente
      (nao ha flag habilita_tef_confiTLS nem pdv_out.db).
    - Nao ha servico socket: o teste chama a CliSiTef32I.dll direto, num
      processo PowerShell 32-bit novo a cada teste (a DLL rele o INI).
    - MySQL pela LIBMYSQL*.DLL do proprio checkout (nada a instalar).
    - Usuario/senha do banco: X:\Checksup\Checksup.ini (qualquer unidade).
    - Caixa: IntegracaoDB.ini (linha 6). CNPJ/numero Fiserv: pdvctr.dbf.

  Compativel com PowerShell 2.0 (Windows 7). Exige administrador e roda em
  32-bit (a CliSiTef e 32-bit); o proprio script se reabre assim.
  O teste exige o caixa fechado (Checkout.exe fora de execucao).

  MODO EM MASSA (-Auto): instalacao sem nenhuma pergunta, para rodar em
  todos os PDVs a partir do servidor (checkout.bat, tarefa agendada etc.).
    - Token: o cadastrado no Checksup (Cadastros > Tokens TLS, tabela pdvtls)
      para o caixa da linha 6 do IntegracaoDB.ini. Sem token = nada muda.
    - Checkout aberto = adia (nao fecha o caixa de ninguem).
    - Ja instalado e testado (C:\checkout\InstalaTLS.ok com o mesmo token)
      = nao faz nada. -Forcar refaz.
    - Teste de comunicacao falhou = volta a configuracao anterior.
    - Resultado: tabela pdvtlsstt (uma linha por caixa), InstalaTLS.log e
      InstalaTLS.status no C:\checkout.
    - Nao exige administrador (tenta mesmo assim e registra no log).
    - -TokenArquivo <arq>: token vem de um arquivo (lido e apagado na hora)
      e e gravado no pdvtls deste caixa. Usado pelo InstalaTLS-Servidor.ps1.
    - -FecharCheckout: fecha o Checkout em vez de adiar.
    - -Reiniciar: reinicia o Windows no fim se o Checkout foi fechado ou
      algo foi alterado (o Checkout volta pelo inicio automatico).
  Codigos de saida do -Auto:
    0 TLS ok (ou ja estava ok)  2 sem token no pdvtls  3 Checkout aberto
    4 teste falhou e voltou ao anterior  5 ja em execucao  1 outro erro
#>
param(
    [switch]$Teste,
    [switch]$Auto,
    [switch]$Forcar,
    [string]$TokenArquivo = '',
    [switch]$FecharCheckout,
    [switch]$Reiniciar,
    [string]$Modo = '',
    [string]$IpSiTef = '',
    [string]$IdLoja = '',
    [string]$IdTerm = '',
    [string]$Parms = '',
    [string]$Status = '',
    [string]$Cancelar = '',
    [int]$PctIni = 5,
    [int]$PctMax = 85,
    [int]$TimeoutSeg = 120,
    [string]$CheckoutDir = 'C:\checkout',
    [string]$ChecksupIni = ''
)

$ErrorActionPreference = 'Stop'
$script:SelfPath = $MyInvocation.MyCommand.Path
$CheckoutDir = $CheckoutDir.TrimEnd('\')

# =========================================================
# CONSTANTES
# =========================================================

$CNPJ_SH_FIX   = '03082643000110'
$OPERADOR      = '999 HIPCOM'
$TLS_TABLE     = 'pdvtls'
$TLS_COL_CAIXA = 'tlscaixa'
$TLS_COL_TOKEN = 'tlstoken'
$TLS_LOJA      = 0                      # igual ao Linux (tlsloja=0)
$URL_TLS       = 'tls-prod.fiservapp.com'
$SENHA_ROOT    = 'hpc00'
$SUFIXO_SENHA  = '@hpcinfo'
$TOKEN_REGEX   = '^[0-9]{4}(-[0-9]{4}){3}$'

$CONFITLS_INI     = Join-Path $CheckoutDir 'CONFITLS.INI'
$CONFITLS_BKP_INI = Join-Path $CheckoutDir 'CONFITLS_BKP.INI'
$SITEF_DLL        = Join-Path $CheckoutDir 'CliSiTef32I.dll'
$INTEGRACAO_INI   = Join-Path $CheckoutDir 'IntegracaoDB.ini'
$PDVCTR_DBF       = Join-Path $CheckoutDir 'pdvctr.dbf'
$FINAL_LOG_FILE   = Join-Path $CheckoutDir 'InstalaTLS.log'
$AUTO_OK_FILE     = Join-Path $CheckoutDir 'InstalaTLS.ok'
$AUTO_STATUS_FILE = Join-Path $CheckoutDir 'InstalaTLS.status'
$STATUS_TABLE     = 'pdvtlsstt'
$VERSAO_SCRIPT    = '2026.12.11'
# Equivalente ao /opt/checkout/clisitef/NaoExcluirControleCliSiTef do Linux.
# No Windows fica em C:\CliSiTef e so existe depois da 1a instalacao do TLS.
# Nunca apagar C:\CliSiTef\ChavesCliSiTef (chaves do pinpad).
$CTRL_CANDIDATOS  = @('C:\CliSiTef\NaoExcluirControleCliSiTef')

# =========================================================
# NATIVO (C# 2.0 - compila no PowerShell 2.0)
# =========================================================

$script:FonteNativa = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class TlsNat
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibraryExW(string caminho, IntPtr reservado, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr modulo, string nome);

    public static IntPtr Carregar(string caminho)
    {
        // LOAD_WITH_ALTERED_SEARCH_PATH: dependencias saem da pasta da DLL
        IntPtr h = LoadLibraryExW(caminho, IntPtr.Zero, 0x00000008);
        if (h == IntPtr.Zero)
            throw new Exception("Nao foi possivel carregar " + caminho + " (erro " + Marshal.GetLastWin32Error() + ")");
        return h;
    }

    public static Delegate Funcao(IntPtr modulo, string nome, Type tipo)
    {
        IntPtr p = GetProcAddress(modulo, nome);
        if (p == IntPtr.Zero) throw new Exception("Funcao " + nome + " ausente na DLL");
        return Marshal.GetDelegateForFunctionPointer(p, tipo);
    }
}

public class TlsMyDb
{
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate IntPtr FnPtr(IntPtr a);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate void FnVoid(IntPtr a);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate ulong FnU64(IntPtr a);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate int FnOpt(IntPtr m, int opcao, ref uint valor);
    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    public delegate IntPtr FnConn(IntPtr m, string host, string user, string pass, string db, uint port, string sock, uint flags);
    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    public delegate int FnQuery(IntPtr m, string sql);

    FnPtr init, storeResult, fetchRow, error;
    FnVoid freeResult, close;
    FnU64 affected;
    FnOpt options;
    FnConn connect;
    FnQuery query;
    IntPtr conn = IntPtr.Zero;

    public TlsMyDb(string dll)
    {
        IntPtr h = TlsNat.Carregar(dll);
        init        = (FnPtr)TlsNat.Funcao(h, "mysql_init", typeof(FnPtr));
        storeResult = (FnPtr)TlsNat.Funcao(h, "mysql_store_result", typeof(FnPtr));
        fetchRow    = (FnPtr)TlsNat.Funcao(h, "mysql_fetch_row", typeof(FnPtr));
        error       = (FnPtr)TlsNat.Funcao(h, "mysql_error", typeof(FnPtr));
        freeResult  = (FnVoid)TlsNat.Funcao(h, "mysql_free_result", typeof(FnVoid));
        close       = (FnVoid)TlsNat.Funcao(h, "mysql_close", typeof(FnVoid));
        affected    = (FnU64)TlsNat.Funcao(h, "mysql_affected_rows", typeof(FnU64));
        options     = (FnOpt)TlsNat.Funcao(h, "mysql_options", typeof(FnOpt));
        connect     = (FnConn)TlsNat.Funcao(h, "mysql_real_connect", typeof(FnConn));
        query       = (FnQuery)TlsNat.Funcao(h, "mysql_query", typeof(FnQuery));
    }

    public void Conectar(string host, uint port, string user, string pass, string db)
    {
        Fechar();
        IntPtr m = init(IntPtr.Zero);
        if (m == IntPtr.Zero) throw new Exception("mysql_init falhou");
        uint t = 5;
        options(m, 0, ref t); // MYSQL_OPT_CONNECT_TIMEOUT
        if (connect(m, host, user, pass, db, port, null, 0) == IntPtr.Zero)
        {
            string e = Marshal.PtrToStringAnsi(error(m));
            close(m);
            throw new Exception(e);
        }
        conn = m;
    }

    void Consultar(string sql)
    {
        if (conn == IntPtr.Zero) throw new Exception("sem conexao com o MySQL");
        if (query(conn, sql) != 0) throw new Exception(Marshal.PtrToStringAnsi(error(conn)));
    }

    public long Executar(string sql)
    {
        Consultar(sql);
        long n = (long)affected(conn);
        IntPtr r = storeResult(conn);
        if (r != IntPtr.Zero) freeResult(r);
        return n;
    }

    public string Escalar(string sql)
    {
        Consultar(sql);
        IntPtr r = storeResult(conn);
        if (r == IntPtr.Zero) return null;
        string v = null;
        IntPtr row = fetchRow(r);
        if (row != IntPtr.Zero)
        {
            IntPtr c = Marshal.ReadIntPtr(row);
            if (c != IntPtr.Zero) v = Marshal.PtrToStringAnsi(c);
        }
        freeResult(r);
        return v;
    }

    public void Fechar()
    {
        if (conn != IntPtr.Zero) { close(conn); conn = IntPtr.Zero; }
    }
}

public class TlsSiTef
{
    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    public delegate int FnCfg(string ip, string loja, string terminal, short reservado, string parametros);
    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    public delegate int FnIni(int funcao, string valor, string cupom, string data, string hora, string operador, string paramAdic);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate int FnCont(ref int comando, ref int tipoCampo, ref short tamMinimo, ref short tamMaximo, [In, Out] byte[] buffer, int tamBuffer, int continua);
    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Ansi)]
    public delegate void FnFin(short confirma, string cupom, string data, string hora, string paramAdic);

    FnCfg cfg; FnIni ini; FnCont cont; FnFin fin;
    public int Comando;
    public int TipoCampo;
    public short TamMinimo;
    public short TamMaximo;
    public byte[] Buffer = new byte[20000];

    public TlsSiTef(string dll)
    {
        IntPtr h = TlsNat.Carregar(dll);
        cfg  = (FnCfg)TlsNat.Funcao(h, "ConfiguraIntSiTefInterativoEx", typeof(FnCfg));
        ini  = (FnIni)TlsNat.Funcao(h, "IniciaFuncaoSiTefInterativo", typeof(FnIni));
        cont = (FnCont)TlsNat.Funcao(h, "ContinuaFuncaoSiTefInterativo", typeof(FnCont));
        fin  = (FnFin)TlsNat.Funcao(h, "FinalizaFuncaoSiTefInterativo", typeof(FnFin));
    }

    public int Configurar(string ip, string loja, string terminal, string parametros)
    {
        return cfg(ip, loja, terminal, 0, parametros);
    }

    public int Iniciar(int funcao, string valor, string cupom, string data, string hora, string operador, string paramAdic)
    {
        Comando = 0; TipoCampo = 0; TamMinimo = 0; TamMaximo = 0;
        return ini(funcao, valor, cupom, data, hora, operador, paramAdic);
    }

    public int Continuar(string resposta, int continua)
    {
        Array.Clear(Buffer, 0, Buffer.Length);
        if (resposta != null)
        {
            byte[] b = Encoding.Default.GetBytes(resposta);
            Array.Copy(b, Buffer, Math.Min(b.Length, Buffer.Length - 1));
        }
        return cont(ref Comando, ref TipoCampo, ref TamMinimo, ref TamMaximo, Buffer, Buffer.Length, continua);
    }

    public string Texto()
    {
        int n = Array.IndexOf(Buffer, (byte)0);
        if (n < 0) n = Buffer.Length;
        return Encoding.Default.GetString(Buffer, 0, n);
    }

    public void Finalizar(short confirma, string cupom, string data, string hora)
    {
        fin(confirma, cupom, data, hora, "");
    }
}
'@

function Import-Nativo {
    if (-not ('TlsNat' -as [type])) {
        Add-Type -TypeDefinition $script:FonteNativa -Language CSharp
    }
}

# =========================================================
# HELPERS GERAIS / LOG
# =========================================================

function Write-Log([string]$m) {
    if (-not $script:Audit) { return }
    $linha = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m
    try { [IO.File]::AppendAllText($script:Audit, $linha + "`r`n", [Text.Encoding]::UTF8) } catch { }
}

function Write-LogSep { Write-Log '----------------------------------------------------------------' }

function Get-Mascara([string]$v) {
    if (-not $v -or $v.Length -le 4) { return '****' }
    return $v.Substring(0, 2) + '****' + $v.Substring($v.Length - 2)
}

function Get-Digitos([string]$s) {
    if (-not $s) { return '' }
    return ($s -replace '[^0-9]', '')
}

function Get-Linha($linhas, [int]$i) {
    if ($linhas -and $i -lt @($linhas).Count -and $null -ne @($linhas)[$i]) { return ([string]@($linhas)[$i]).Trim() }
    return ''
}

function Get-MsgErro($erro) {
    $e = $erro.Exception
    while ($e.InnerException) { $e = $e.InnerException }
    return $e.Message
}

function Get-SenhaDia {
    $hoje = Get-Date
    $dia = $hoje.Day
    $mes = $hoje.Month
    $diaMes = $dia * 100 + $mes
    if ($dia -le 9) { $mult = 1789 }
    elseif ($dia -le 19) { $mult = 2789 }
    elseif ($dia -le 29) { $mult = 3789 }
    else { $mult = 4789 }
    $result = $diaMes * $mult
    $s = [string]$result
    if ($s.Length -ge 7) { return $s.Substring(3, 4) }
    if ($s.Length -gt 4) { return $s.Substring($s.Length - 4, 4) }
    return $s.PadLeft(4, '0')
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-MsgTransitoria([string]$msg) {
    if (-not $msg) { return $true }
    if ($msg -eq 'Conectando Servidor') { return $true }
    if ($msg -eq 'Servidor Conectado') { return $true }
    if ($msg -like 'v.*Selecione a opcao desejada') { return $true }
    if ($msg -like '1:Teste de comunicacao*') { return $true }
    return $false
}

function Format-MsgSiTef([string]$m) {
    if (-not $m) { return '' }
    return ($m -replace "`r", '').Trim()
}

# =========================================================
# LOCALIZACAO DE ARQUIVOS / LEITURA DE CONFIGURACAO
# =========================================================

# Procura <unidade>:\Checksup\Checksup.ini em todas as unidades. Unidade de
# rede vira caminho UNC: o processo elevado (admin) nao enxerga as letras
# mapeadas pelo usuario.
function Find-ChecksupIni {
    $candidatos = @()
    try {
        foreach ($d in [IO.DriveInfo]::GetDrives()) {
            if ([string]$d.DriveType -eq 'CDRom') { continue }
            $letra = $d.Name.Substring(0, 2)
            $base = $d.Name
            if ([string]$d.DriveType -eq 'Network') {
                try {
                    $disco = Get-WmiObject Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $letra)
                    if ($disco -and $disco.ProviderName) { $base = $disco.ProviderName.TrimEnd('\') + '\' }
                } catch { }
            }
            $candidatos += (Join-Path $base 'Checksup\Checksup.ini')
        }
    } catch { }
    try {
        foreach ($k in @(Get-ChildItem 'HKCU:\Network' -ErrorAction SilentlyContinue)) {
            $rp = (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).RemotePath
            if ($rp) { $candidatos += (Join-Path $rp 'Checksup\Checksup.ini') }
        }
    } catch { }
    foreach ($c in $candidatos) {
        try { if (Test-Path -LiteralPath $c) { return $c } } catch { }
    }
    return ''
}

# Regra das credenciais: sem usuario -> root/hpc00; root -> hpc00;
# outro usuario -> usuario + @hpcinfo.
function Get-SenhaPadrao([string]$usuario) {
    if (-not $usuario -or $usuario -eq 'root') { return $SENHA_ROOT }
    return $usuario + $SUFIXO_SENHA
}

function Split-HostPorta([string]$h) {
    $porta = 3306
    if ($h -match '^(.+):([0-9]+)$') { $h = $matches[1]; $porta = [int]$matches[2] }
    return @($h, $porta)
}

function Read-ConfigBanco {
    $cfg = @{ Origem = ''; Host = ''; Porta = 3306; Usuario = ''; Senha = ''; Banco = ''; Loja = '' }

    $ck = $script:ChecksupIniUsado
    if ($ck -and (Test-Path -LiteralPath $ck)) {
        $l = @(Get-Content -LiteralPath $ck)
        $partes = @((Get-Linha $l 0) -split '\s+' | Where-Object { $_ })
        if ($partes.Count -ge 1) {
            $hp = Split-HostPorta $partes[0]
            $cfg.Host = $hp[0]; $cfg.Porta = $hp[1]
            if ($partes.Count -ge 2) { $cfg.Usuario = $partes[1] } else { $cfg.Usuario = 'root' }
            $cfg.Senha = Get-SenhaPadrao $cfg.Usuario
            $cfg.Banco = Get-Linha $l 1
            $cfg.Loja = Get-Linha $l 2
            $cfg.Origem = $ck
            return $cfg
        }
    }

    # Fallback: IntegracaoDB.ini (host, banco, usuario, senha criptografada, ...)
    $l = @(Get-Content -LiteralPath $INTEGRACAO_INI)
    $hp = Split-HostPorta (Get-Linha $l 0)
    $cfg.Host = $hp[0]; $cfg.Porta = $hp[1]
    $cfg.Banco = Get-Linha $l 1
    $cfg.Usuario = Get-Linha $l 2
    if (-not $cfg.Usuario) { $cfg.Usuario = 'root' }
    $cfg.Senha = Get-SenhaPadrao $cfg.Usuario
    $cfg.Origem = $INTEGRACAO_INI
    return $cfg
}

# Le o primeiro registro valido de um .dbf (dBase III/IV; dBase 7 basico).
function Read-Dbf([string]$caminho) {
    $fs = New-Object IO.FileStream($caminho, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        $b = New-Object byte[] ([int]$fs.Length)
        [void]$fs.Read($b, 0, $b.Length)
    } finally { $fs.Close() }

    $n  = [BitConverter]::ToInt32($b, 4)
    $hl = [BitConverter]::ToUInt16($b, 8)
    $rl = [BitConverter]::ToUInt16($b, 10)
    $tam = 32; $ini = 32; $tamNome = 11; $offTipo = 11; $offLen = 16
    if (($b[0] -band 0x07) -eq 4) { $tam = 48; $ini = 68; $tamNome = 32; $offTipo = 32; $offLen = 33 }

    $campos = @()
    for ($o = $ini; ($o + $tam) -le $hl -and $b[$o] -ne 0x0D; $o += $tam) {
        $nome = [Text.Encoding]::ASCII.GetString($b, $o, $tamNome).Trim([char]0).Trim()
        $campos += ,@($nome, [int]$b[$o + $offLen])
    }

    $enc = [Text.Encoding]::GetEncoding(1252)
    for ($r = 0; $r -lt $n; $r++) {
        $pos = $hl + $r * $rl
        if (($pos + $rl) -gt $b.Length) { break }
        if ($b[$pos] -eq 0x2A) { continue }
        $reg = @{}
        $p = $pos + 1
        foreach ($c in $campos) {
            $reg[$c[0].ToUpper()] = $enc.GetString($b, $p, $c[1]).Trim()
            $p += $c[1]
        }
        return $reg
    }
    return $null
}

function Find-MysqlDll {
    foreach ($nome in @('libmysql.dll', 'LIBMYSQL51.DLL', 'LIBMYSQL41.DLL')) {
        $p = Join-Path $CheckoutDir $nome
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return ''
}

# =========================================================
# MODO TESTE (processo filho 32-bit; chama a CliSiTef direto)
# =========================================================

function Write-Status([string]$linha) {
    if (-not $Status) { return }
    for ($i = 0; $i -lt 40; $i++) {
        try { [IO.File]::AppendAllText($Status, $linha + "`r`n", (New-Object Text.UTF8Encoding($false))); return } catch { Start-Sleep -Milliseconds 50 }
    }
}

function Send-Resultado([int]$codigo, [string]$msg) {
    $limpa = { param($t) if ($t) { ($t -replace '[|\r\n]', ' ') } else { '' } }
    Write-Status ('RESULT|{0}|{1}|{2}|{3}' -f $codigo, (& $limpa $msg), (& $limpa $script:TUtil), (& $limpa $script:TUltima))
    return $codigo
}

function Get-MsgResolvida([string]$fallback) {
    if ($script:TUtil) { return $script:TUtil }
    if ($script:TUltima) { return $script:TUltima }
    return $fallback
}

# Codigos (iguais ao run_test_once do Linux):
#   0 sucesso | 11 configura falhou | 12 inicia falhou | 21 resultado negativo
#  40 timeout | 90 excecao | 99 cancelado pelo usuario
function Invoke-ModoTeste {
    $script:TUltima = ''
    $script:TUtil = ''
    $s = $null
    $iniciou = $false
    $data = Get-Date -Format 'yyyyMMdd'
    $hora = Get-Date -Format 'HHmmss'
    $cupom = $hora
    try {
        Import-Nativo
        [Environment]::CurrentDirectory = $CheckoutDir
        Set-Location -LiteralPath $CheckoutDir
        Write-Status ('PCT|{0}' -f $PctIni)
        Write-Status ('LOG|MODO={0} DLL={1}' -f $Modo, $SITEF_DLL)
        $s = New-Object TlsSiTef -ArgumentList $SITEF_DLL

        Write-Status ('LOG|CONFIGURA ip={0} idLoja={1} idTerminal={2} parms={3}' -f $IpSiTef, $IdLoja, $IdTerm, $Parms)
        $r = $s.Configurar($IpSiTef, $IdLoja, $IdTerm, $Parms)
        Write-Status ('LOG|CONFIGURA_RESULT={0}' -f $r)
        if ($r -ne 0) { return (Send-Resultado 11 ('A CliSiTef recusou a configuração (retorno {0})' -f $r)) }
        $base = $PctIni + 5
        Write-Status ('PCT|{0}' -f $base)

        $iniciou = $true
        $r = $s.Iniciar(110, '0', $cupom, $data, $hora, $OPERADOR, '{DevolveStringQRCode=1}')
        Write-Status ('LOG|INICIA_RESULT={0}' -f $r)
        if ($r -eq 0) {
            $s.Finalizar(1, $cupom, $data, $hora)
            return (Send-Resultado 0 'Servidor Ativo')
        }
        if ($r -ne 10000) { return (Send-Resultado 12 ('A CliSiTef não iniciou o teste (retorno {0})' -f $r)) }

        $inicio = Get-Date
        $resp = $null
        $selecionou = $false
        $ultPct = -1
        $passo = 0
        while ($true) {
            $passo++
            $dec = ((Get-Date) - $inicio).TotalSeconds
            if ($dec -ge $TimeoutSeg) {
                Write-Status ('LOG|TIMEOUT apos {0} s' -f $TimeoutSeg)
                $s.Finalizar(0, $cupom, $data, $hora)
                return (Send-Resultado 40 (Get-MsgResolvida 'Sem resposta do servidor (tempo esgotado)'))
            }
            if ($Cancelar -and (Test-Path -LiteralPath $Cancelar)) {
                Write-Status 'LOG|ABORTO: cancelamento pedido pelo operador (Ctrl+C)'
                $s.Finalizar(0, $cupom, $data, $hora)
                return (Send-Resultado 99 'Teste cancelado')
            }

            # Progressao ease-out quadratica (igual ao Linux), por tempo.
            $t = $dec / $TimeoutSeg
            $pct = [int]($base + ($PctMax - $base) * (2 * $t - $t * $t))
            if ($pct -ne $ultPct) { Write-Status ('PCT|{0}' -f $pct); $ultPct = $pct }

            $r = $s.Continuar($resp, 0)
            $resp = $null
            $msg = Format-MsgSiTef $s.Texto()
            Write-Status ('LOG|CONTINUA_{0} ret={1} cmd={2} tipo={3} tmin={4} tmax={5} msg={6}' -f $passo, $r, $s.Comando, $s.TipoCampo, $s.TamMinimo, $s.TamMaximo, ($msg -replace '[\r\n]', ' '))

            if ($r -ne 10000) {
                if ($r -eq 0) {
                    $s.Finalizar(1, $cupom, $data, $hora)
                    return (Send-Resultado 0 'Servidor Ativo')
                }
                $s.Finalizar(0, $cupom, $data, $hora)
                return (Send-Resultado 21 (Get-MsgResolvida ('Falha na comunicação (retorno {0})' -f $r)))
            }

            if ($msg) {
                $script:TUltima = $msg
                if (-not (Test-MsgTransitoria $msg)) { $script:TUtil = $msg }
                elseif ($msg -match '127\.0\.0\.1|fiservapp\.com') { $script:TUtil = $msg }

                if (-not $selecionou -and $msg -match '1:Teste de comunicacao') {
                    Write-Status 'LOG|DECISAO: menu Teste de comunicacao (opcao 1)'
                    $resp = '1'; $selecionou = $true
                    continue
                }
                if ($msg -match '^Confirma o teste de comunicacao .*fiservapp\.com') {
                    Write-Status 'LOG|MARCO: confirmacao do teste TLS (opcao 0)'
                    $resp = '0'
                    continue
                }
                if ($msg -match '^Confirma o teste de comunicacao .*127\.0\.0\.1') {
                    Write-Status 'LOG|MARCO: confirmacao do teste GSURF (opcao 0)'
                    $resp = '0'
                    continue
                }
            }
            if ($s.Comando -eq 23) { Start-Sleep -Milliseconds 100 }
        }
    } catch {
        $e = Get-MsgErro $_
        Write-Status ('LOG|EXCECAO: {0}' -f $e)
        if ($s -and $iniciou) { try { $s.Finalizar(0, $cupom, $data, $hora) } catch { } }
        return (Send-Resultado 90 ('Erro na CliSiTef: {0}' -f $e))
    }
}

if ($Teste) {
    $codigo = Invoke-ModoTeste
    exit $codigo
}

# =========================================================
# AMBIENTE: 32-bit + administrador + STA (relanca se preciso)
# =========================================================

function Confirm-Ambiente {
    $is32 = ([IntPtr]::Size -eq 4)
    $adm = Test-Admin
    if ($is32 -and $adm) { return }
    # Em massa ninguem clica no UAC: segue sem elevar (so troca para 32-bit).
    if ($is32 -and $Auto) { return }

    if (-not $script:SelfPath) {
        Write-Host 'Abra o InstalaTLS pelo arquivo TLS.ps1.'
        exit 1
    }
    $ps = Join-Path $env:windir 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps)) { $ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe' }

    # Acha o Checksup.ini antes de elevar: o admin nao ve as unidades mapeadas.
    $ck = $ChecksupIni
    if (-not $ck) { $ck = Find-ChecksupIni }

    $a = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -CheckoutDir "{1}"' -f $script:SelfPath, $CheckoutDir
    if ($ck) { $a += (' -ChecksupIni "{0}"' -f $ck.TrimEnd('\')) }
    if ($Auto) {
        # Mesmo processo pai espera o filho 32-bit e devolve o codigo dele.
        $a += ' -Auto'
        if ($Forcar) { $a += ' -Forcar' }
        if ($TokenArquivo) { $a += (' -TokenArquivo "{0}"' -f $TokenArquivo) }
        if ($FecharCheckout) { $a += ' -FecharCheckout' }
        if ($Reiniciar) { $a += ' -Reiniciar' }
        try {
            $p = Start-Process -FilePath $ps -ArgumentList $a -Wait -PassThru -WindowStyle Hidden
            exit $p.ExitCode
        } catch {
            Write-Host ('Falha ao reabrir em 32-bit: ' + $_)
            exit 1
        }
    }
    try {
        if ($adm) { Start-Process -FilePath $ps -ArgumentList $a }
        else { Start-Process -FilePath $ps -ArgumentList $a -Verb RunAs }
    } catch {
        Write-Host 'É preciso permitir a execução como administrador.'
        exit 1
    }
    exit 0
}

# =========================================================
# INTERFACE (console do PowerShell; sem janelas)
# =========================================================
# Caixa costuma rodar em 640x480: tudo quebra pela largura real da janela.
# Console do Windows nao tem negrito: destaque = cor clara + faixa com fundo.
#   titulo: faixa DarkCyan | rotulo: Gray | valor: Yellow | pergunta: Cyan
#   OK: Green | erro: Red | aviso: Yellow | dica: DarkGray

function Get-LarguraTexto {
    $w = 56
    try { $w = [Console]::WindowWidth - 4 } catch { }
    if ($w -lt 30) { $w = 30 }
    if ($w -gt 76) { $w = 76 }
    return $w
}

# Quebra $texto em linhas de no maximo $larg caracteres.
function Split-Linhas([string]$texto, [int]$larg) {
    $saida = @()
    foreach ($par in ($texto -split "`r?`n")) {
        $linha = ''
        foreach ($pal in ($par -split ' ')) {
            while ($pal.Length -gt $larg) {
                if ($linha) { $saida += $linha; $linha = '' }
                $saida += $pal.Substring(0, $larg)
                $pal = $pal.Substring($larg)
            }
            if (-not $linha) { $linha = $pal }
            elseif (($linha.Length + 1 + $pal.Length) -le $larg) { $linha = $linha + ' ' + $pal }
            else { $saida += $linha; $linha = $pal }
        }
        $saida += $linha
    }
    return ,$saida
}

function Write-Linhas([string]$texto, [string]$cor) {
    if (-not $cor) { $cor = 'White' }
    foreach ($l in (Split-Linhas $texto (Get-LarguraTexto))) { Write-Host ('  ' + $l) -ForegroundColor $cor }
}

function Write-Faixa([string]$texto, [string]$fundo, [string]$frente) {
    $larg = (Get-LarguraTexto) + 2
    foreach ($l in (Split-Linhas $texto ($larg - 2))) {
        Write-Host ' ' -NoNewline
        Write-Host ((' ' + $l).PadRight($larg)) -BackgroundColor $fundo -ForegroundColor $frente
    }
}

function Write-Titulo([string]$texto) {
    Write-Host ''
    $l = @($texto -split "`r?`n")
    Write-Faixa $l[0] 'DarkCyan' 'White'
    if ($l.Count -gt 1) { Write-Linhas (($l[1..($l.Count - 1)]) -join "`n") 'White' }
}

# "  Rotulo ......: valor" com valor em destaque.
function Write-Campo([string]$rotulo, [string]$valor, [string]$cor) {
    if (-not $cor) { $cor = 'Yellow' }
    $tamRot = 14
    $larg = Get-LarguraTexto
    $resto = $larg - $tamRot - 2
    if ($resto -lt 12) { $resto = 12 }
    $linhas = Split-Linhas ([string]$valor) $resto
    Write-Host ('  ' + $rotulo.PadRight($tamRot) + ': ') -NoNewline -ForegroundColor Gray
    Write-Host $linhas[0] -ForegroundColor $cor
    for ($i = 1; $i -lt $linhas.Count; $i++) {
        Write-Host ('  ' + (' ' * ($tamRot + 2)) + $linhas[$i]) -ForegroundColor $cor
    }
}

function Write-Dica([string]$texto) { Write-Host ('  ' + $texto) -ForegroundColor DarkGray }

function Read-Campo([string]$rotulo) {
    Write-Host ('  ' + $rotulo + ' ') -NoNewline -ForegroundColor Cyan
    return [string](Read-Host)
}

function Show-Mensagem([string]$texto, [string]$tipo) {
    Write-Log ('UI_MSG[{0}]={1}' -f $tipo, ($texto -replace '[\r\n]+', ' | '))
    Write-Host ''
    if ($tipo -eq 'erro') { Write-Faixa 'ERRO' 'DarkRed' 'White'; Write-Linhas $texto 'Red' }
    elseif ($tipo -eq 'aviso') { Write-Faixa 'ATENÇÃO' 'DarkYellow' 'Black'; Write-Linhas $texto 'Yellow' }
    elseif ($tipo -eq 'ok') { Write-Faixa 'OK' 'DarkGreen' 'White'; Write-Linhas $texto 'Green' }
    else { Write-Linhas $texto 'White' }
}

function Ask-SimNao([string]$texto) {
    Write-Host ''
    Write-Linhas $texto 'White'
    while ($true) {
        $r = (Read-Campo '[S/N]').Trim().ToUpper()
        if ($r -eq 'S' -or $r -eq 'SIM') { Write-Log ('UI_PERGUNTA={0} -> SIM' -f ($texto -replace '[\r\n]+', ' | ')); return $true }
        if ($r -eq 'N' -or $r -eq 'NAO' -or $r -eq 'NÃO') { Write-Log ('UI_PERGUNTA={0} -> NAO' -f ($texto -replace '[\r\n]+', ' | ')); return $false }
        Write-Dica 'Digite S ou N.'
    }
}

function Read-Senha([string]$rotulo) {
    Write-Host ('  ' + $rotulo + ' ') -NoNewline -ForegroundColor Cyan
    $seg = Read-Host -AsSecureString
    $p = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($seg)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($p) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p) }
}

# Dois campos (login/credenciais). Campo 1 vazio sem padrao = cancelar.
# Retorna @(campo1, campo2) ou $null.
function Ask-DoisCampos([string]$texto, [string]$rot1, [string]$rot2, [string]$padrao1, [string]$botaoOk) {
    Write-Titulo $texto
    $p1 = $rot1 + ':'
    if ($padrao1) { $p1 = '{0} [{1}]:' -f $rot1, $padrao1 }
    $v1 = ''
    while (-not $v1) {
        $v1 = (Read-Campo $p1).Trim()
        if (-not $v1 -and $padrao1) { $v1 = $padrao1 }
    }
    $v2 = Read-Senha ($rot2 + ':')
    return @($v1, $v2)
}

function Ask-Texto([string]$texto, [string]$rotulo) {
    Write-Host ''
    Write-Linhas $texto 'White'
    $v = ''
    while (-not $v) { $v = (Read-Campo $rotulo).Trim() }
    return $v
}

# $texto vazio = sem titulo (quem chama ja mostrou o contexto).
function Ask-Opcao([string]$texto, [string[]]$opcoes) {
    if ($texto) { Write-Titulo $texto }
    for ($i = 0; $i -lt $opcoes.Count; $i++) {
        Write-Host ('  {0}' -f ($i + 1)) -NoNewline -ForegroundColor Yellow
        Write-Host (' - ' + $opcoes[$i]) -ForegroundColor White
    }
    while ($true) {
        $r = (Read-Campo 'Opção:').Trim()
        $n = 0
        if ([int]::TryParse($r, [ref]$n) -and $n -ge 1 -and $n -le $opcoes.Count) { return $opcoes[$n - 1] }
        Write-Dica ('Digite um número de 1 a {0}.' -f $opcoes.Count)
    }
}

function Start-Progresso {
    $script:ProgressoAtivo = $true
    $script:UltMsgTela = ''
    Write-Titulo 'Configurando TLS'
    Write-Dica 'Ctrl+C cancela e restaura a configuração anterior.'
}

function Set-Progresso([int]$pct, [string]$msg) {
    if (-not $script:ProgressoAtivo) { return }
    if ($pct -lt 0) { $pct = 0 }
    if ($pct -gt 100) { $pct = 100 }
    if (-not $msg) { $msg = $script:Rotulo }
    Write-Progress -Activity 'TLS' -Status ('{0}  ({1}%)' -f $msg, $pct) -PercentComplete $pct
    if ($msg -ne $script:UltMsgTela) { Write-Linhas ('> ' + $msg) 'Cyan'; $script:UltMsgTela = $msg }
    if ($pct -ne $script:UltPctLog -or $msg -ne $script:UltMsgLog) {
        Write-Log ('UI_PROGRESS={0}% MSG={1}' -f $pct, $msg)
        $script:UltPctLog = $pct; $script:UltMsgLog = $msg
    }
}

function Close-Progresso {
    if (-not $script:ProgressoAtivo) { return }
    $script:ProgressoAtivo = $false
    try { Write-Progress -Activity 'TLS' -Status 'Concluído' -Completed } catch { }
}

function Format-Cnpj([string]$c) {
    if ($c -match '^(\d{2})(\d{3})(\d{3})(\d{4})(\d{2})$') {
        return ('{0}.{1}.{2}/{3}-{4}' -f $matches[1], $matches[2], $matches[3], $matches[4], $matches[5])
    }
    return $c
}

# =========================================================
# FINALIZACAO / ROLLBACK
# =========================================================

function Complete-Log {
    if (-not $script:LogHabilitado) { return }
    # Em massa o log e gravado sempre, no Exit-Script (depois do resultado).
    if ($Auto) { return }
    if (Ask-SimNao 'Salvar o log desta execução?') {
        try {
            Copy-Item -LiteralPath $script:Audit -Destination $FINAL_LOG_FILE -Force
            Show-Mensagem ('Log salvo em ' + $FINAL_LOG_FILE) 'ok'
        } catch {
            Show-Mensagem ('Não foi possível salvar o log em ' + $FINAL_LOG_FILE + '.') 'aviso'
        }
    }
}

# =========================================================
# MODO EM MASSA: resultado por caixa (banco + arquivo local)
# =========================================================

function Get-ResultadoAuto([int]$codigo) {
    if ($script:AutoResultado) { return $script:AutoResultado }
    if ($codigo -eq 0) { return 'OK' }
    return 'ERRO'
}

# Uma linha por caixa (REPLACE pela chave loja+caixa). Tabela propria para
# nao misturar com a pdvstt do Checksup (que e uma linha por CNPJ+rotina).
function Save-StatusBanco([string]$resultado, [int]$codigo, [string]$msg) {
    if (-not $script:Db -or -not $script:NumCaixa) { return }
    try {
        $ddl = "CREATE TABLE IF NOT EXISTS {0} (" +
            "stlloja numeric(3) NOT NULL DEFAULT 0, stlcaixa numeric(3) NOT NULL DEFAULT 0, " +
            "stlcnpj char(14) NOT NULL DEFAULT '', stlresultado char(30) NOT NULL DEFAULT '', " +
            "stlcodigo int NOT NULL DEFAULT 0, stlmsg varchar(250) NOT NULL DEFAULT '', " +
            "stltoken char(30) NOT NULL DEFAULT '', stlversao char(12) NOT NULL DEFAULT '', " +
            "stlmaquina char(40) NOT NULL DEFAULT '', stldatahora datetime NULL, " +
            "PRIMARY KEY (stlloja, stlcaixa)) COMMENT='InstalaTLS - resultado por caixa'"
        [void](Invoke-Db ($ddl -f $STATUS_TABLE) -SemRetentar)
        $limpa = { param($t) if ($t) { ([string]$t -replace "[\\']", ' ' -replace '[\r\n]+', ' | ') } else { '' } }
        $m = & $limpa $msg
        if ($m.Length -gt 250) { $m = $m.Substring(0, 250) }
        $sql = "REPLACE INTO {0} (stlloja, stlcaixa, stlcnpj, stlresultado, stlcodigo, stlmsg, stltoken, stlversao, stlmaquina, stldatahora) VALUES ({1}, {2}, '{3}', '{4}', {5}, '{6}', '{7}', '{8}', '{9}', NOW())" -f `
            $STATUS_TABLE, $TLS_LOJA, $script:NumCaixa, (& $limpa $script:CnpjLoja), $resultado, $codigo, $m, (Get-Mascara $script:TokenTls), $VERSAO_SCRIPT, (& $limpa $env:COMPUTERNAME)
        [void](Invoke-Db $sql -SemRetentar)
        Write-Log ('STATUS_BANCO={0} gravado em {1}' -f $resultado, $STATUS_TABLE)
    } catch {
        Write-Log ('WARN: falha ao gravar status no banco: {0}' -f $_)
    }
}

function Save-StatusAuto([int]$codigo) {
    if (-not $Auto) { return }
    $res = Get-ResultadoAuto $codigo
    $msg = $script:MsgFinal
    Write-Log ('RESULTADO_AUTO={0} codigo={1} msg={2}' -f $res, $codigo, $msg)
    Save-StatusBanco $res $codigo $msg
    $linha = '{0}|{1}|{2}|caixa={3}|{4}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $res, $codigo, $script:NumCaixa, ($msg -replace '[\r\n]+', ' | ')
    try { [IO.File]::WriteAllText($AUTO_STATUS_FILE, $linha + "`r`n", [Text.Encoding]::UTF8) } catch { }
    if ($res -eq 'OK' -and $script:TokenTls) {
        # Marca de "ja instalado e testado": a proxima execucao nao repete.
        try { [IO.File]::WriteAllText($AUTO_OK_FILE, $script:TokenTls + "`r`n", (New-Object Text.ASCIIEncoding)) } catch { }
    }
}

# Sai do modo em massa sem alterar nada (sem token, Checkout aberto...).
function Stop-Auto([string]$resultado, [int]$codigo, [string]$msg) {
    $script:RollbackOn = $false
    $script:AutoResultado = $resultado
    $script:MsgFinal = $msg
    Write-Log ('AUTO_ENCERRADO={0}: {1}' -f $resultado, $msg)
    Show-Mensagem $msg 'aviso'
    Complete-Log
    Exit-Script $codigo
}

function Exit-Script([int]$codigo) {
    Close-Progresso
    $reiniciar = $false
    if ($Auto) {
        # Reinicia so se mexeu no caixa (Checkout fechado ou config alterada).
        $reiniciar = ($Reiniciar -and ($script:CheckoutFoiFechado -or $script:Alterou))
        if ($reiniciar) {
            if ($script:MsgFinal) { $script:MsgFinal += ' | PDV reiniciando' } else { $script:MsgFinal = 'PDV reiniciando' }
            Write-Log 'REINICIO_AGENDADO=20s'
        }
        Save-StatusAuto $codigo
        # Acumula as execucoes no InstalaTLS.log do caixa.
        try { [IO.File]::AppendAllText($FINAL_LOG_FILE, [IO.File]::ReadAllText($script:Audit), [Text.Encoding]::UTF8) } catch { }
    }
    try { if ($script:Db) { $script:Db.Fechar() } } catch { }
    $script:DbSenha = $null
    $script:TokenTls = $null
    $script:TokenAtual = $null
    $script:OrigToken = $null
    if ($script:TmpDir -and (Test-Path -LiteralPath $script:TmpDir)) {
        try { Remove-Item -LiteralPath $script:TmpDir -Recurse -Force } catch { }
    }
    try { if ($script:Mutex) { $script:Mutex.ReleaseMutex(); $script:Mutex.Close(); $script:Mutex = $null } } catch { }
    $script:Saindo = $true
    Write-Host ''
    if (-not $Auto) { try { [void](Read-Host '  Pressione Enter para fechar') } catch { } }
    if ($reiniciar) {
        try { & shutdown.exe /r /t 20 /d p:4:1 /c 'InstalaTLS: reiniciando para aplicar o TLS' } catch { }
    }
    exit $codigo
}

function Show-Final([string]$msg, [bool]$ok) {
    $script:MsgFinal = $msg
    Set-Progresso 100 $msg
    Close-Progresso
    Write-Log ('UI_FINAL_SCREEN={0}' -f $msg)
    $texto = $msg -replace ' \| ', "`n"
    if ($script:CheckoutFoiFechado) { $texto += "`r`n`r`nO Checkout foi fechado para o teste. Abra-o de novo pelo atalho de sempre." }
    Write-Titulo 'Resultado'
    if ($ok) { Show-Mensagem $texto 'ok' } else { Show-Mensagem $texto 'erro' }
    Complete-Log
}

function Invoke-Db([string]$sql, [switch]$Escalar, [switch]$SemRetentar) {
    $tentativas = 2
    if ($SemRetentar) { $tentativas = 1 }
    for ($t = 1; $t -le $tentativas; $t++) {
        try {
            if ($Escalar) { return $script:Db.Escalar($sql) }
            return $script:Db.Executar($sql)
        } catch {
            $e = Get-MsgErro $_
            Write-Log ('MYSQL_ERRO (tentativa {0}/{1}): {2}' -f $t, $tentativas, $e)
            if ($t -ge $tentativas) { throw $e }
            try { $script:Db.Conectar($script:DbHost, [uint32]$script:DbPorta, $script:DbUsuario, $script:DbSenha, $script:DbBanco) }
            catch { throw (Get-MsgErro $_) }
        }
    }
}

function Invoke-Rollback {
    if (-not $script:RollbackOn) {
        Write-Log 'ROLLBACK: já executado ou não habilitado'
        return
    }
    $script:RollbackOn = $false
    Write-LogSep
    Write-Log 'INICIANDO ROLLBACK'
    $falhas = @()

    # Token: DELETE + INSERT do original na mesma conexao/transacao.
    try {
        $where = 'tlsloja={0} AND {1}={2}' -f $TLS_LOJA, $TLS_COL_CAIXA, $script:NumCaixa
        [void](Invoke-Db 'START TRANSACTION' -SemRetentar)
        [void](Invoke-Db ('DELETE FROM {0} WHERE {1}' -f $TLS_TABLE, $where) -SemRetentar)
        if ($script:OrigTokenExiste) {
            [void](Invoke-Db ("INSERT INTO {0} (tlsloja, {1}, {2}) VALUES ({3}, {4}, '{5}')" -f $TLS_TABLE, $TLS_COL_CAIXA, $TLS_COL_TOKEN, $TLS_LOJA, $script:NumCaixa, ($script:OrigToken -replace "'", "''")) -SemRetentar)
        }
        [void](Invoke-Db 'COMMIT' -SemRetentar)
        Write-Log ('RESTORE_TOKEN={0}' -f $(if ($script:OrigTokenExiste) { 'original' } else { 'removido' }))
    } catch {
        try { [void](Invoke-Db 'ROLLBACK' -SemRetentar) } catch { }
        Write-Log ('WARN: falha ao restaurar token: {0}' -f $_)
        $falhas += 'token'
    }

    # CONFITLS.INI
    try {
        if ($script:OrigIniExiste -and $script:OrigIniBackup -and (Test-Path -LiteralPath $script:OrigIniBackup)) {
            Copy-Item -LiteralPath $script:OrigIniBackup -Destination $CONFITLS_INI -Force
            Write-Log 'RESTORE_CONFITLS=restaurado'
        } elseif (Test-Path -LiteralPath $CONFITLS_INI) {
            Remove-Item -LiteralPath $CONFITLS_INI -Force
            Write-Log 'RESTORE_CONFITLS=removido'
        }
    } catch {
        Write-Log ('WARN: falha ao restaurar CONFITLS.INI: {0}' -f $_)
        $falhas += 'confitls'
    }

    # Controle TLS nao e restaurado (mesma regra do Linux).
    Write-Log 'RESTORE_CTRL=ignorado_por_regra'
    if ($falhas.Count -gt 0) { Write-Log ('ROLLBACK_RESULT=PARCIAL ({0})' -f ($falhas -join ',')) }
    else { Write-Log 'ROLLBACK_RESULT=COMPLETO' }
}

function Stop-Cancelado {
    Write-Log 'INFO: operação cancelada pelo usuário'
    $restaurou = $false
    if ($script:RollbackOn -and -not $script:SkipRollback) { Invoke-Rollback; $restaurou = $true }
    Close-Progresso
    if ($restaurou) { Show-Mensagem 'Cancelado. A configuração anterior foi restaurada.' 'aviso' }
    else { Show-Mensagem 'Cancelado. Nada foi alterado.' 'aviso' }
    Complete-Log
    if ($Auto) {
        $script:AutoResultado = 'CANCELADO'
        $script:MsgFinal = 'Execução cancelada'
        Exit-Script 1
    }
    Exit-Script 0
}

# Port do die() do Linux.
function Stop-ComErro([string]$msg) {
    Write-Log ('ERRO_FATAL: {0}' -f $msg)
    Write-Log ('ERRO_CONTEXTO: ROLLBACK_ENABLED={0} SKIP_ROLLBACK={1} MODO_TOKEN_ATUAL={2}' -f $script:RollbackOn, $script:SkipRollback, $script:ModoTokenAtual)

    # Em massa nao ha quem decida: qualquer falha volta ao estado anterior
    # (o TEF continua como estava antes, GSurf ou TLS antigo).
    if ($Auto) { $script:SkipRollback = $false }

    if (-not $script:SkipRollback) {
        $tinha = $script:RollbackOn
        Invoke-Rollback
        $fim = 'Não foi possível concluir. | ' + $msg
        if ($tinha) { $fim += ' | A configuração anterior foi restaurada.' }
        $cod = 1
        if ($Auto) {
            if ($script:AutoFalhaTeste) { $script:AutoResultado = 'FALHA_TESTE'; $cod = 4 }
            else { $script:AutoResultado = 'ERRO' }
            if ($tinha) { $script:AutoResultado += '_REVERTIDO' }
        }
        Show-Final $fim $false
        Exit-Script $cod
    }

    Write-Log 'ROLLBACK: ignorado (erro de comunicação)'
    $script:RollbackOn = $false
    $base = $script:TestMsg
    if (-not $base) { $base = 'Falha na comunicação' }
    if (Ask-SimNao ('Teste TLS: ' + $base + "`r`n`r`nVoltar o PDV para GSurf?")) {
        Invoke-RetornoGsurf $false
    } else {
        Write-Log ('RESULTADO_FINAL: modo=TLS (sem retorno para GSurf) msg={0}' -f $script:TestMsg)
        if ($script:TestMsg -eq 'Servidor Ativo') {
            Show-Final ('Comunicação OK | {0} | PDV em modo TLS' -f $script:TestMsg) $true
        } else {
            Show-Final ('Falha na comunicação | {0} | PDV continua em modo TLS' -f $base) $false
        }
    }
    Exit-Script 1
}

# =========================================================
# ETAPAS
# =========================================================

function Confirm-Arquivos {
    if (-not (Test-Path -LiteralPath $CheckoutDir)) { Stop-ComErro ('Pasta do Checkout não encontrada: ' + $CheckoutDir) }
    if (-not (Test-Path -LiteralPath $SITEF_DLL)) { Stop-ComErro ('CliSiTef não encontrada: ' + $SITEF_DLL) }
    if (-not (Test-Path -LiteralPath $INTEGRACAO_INI)) { Stop-ComErro ('Arquivo não encontrado: ' + $INTEGRACAO_INI) }
    $script:MysqlDll = Find-MysqlDll
    if (-not $script:MysqlDll) { Stop-ComErro ('Biblioteca do MySQL (LIBMYSQL*.DLL) não encontrada em ' + $CheckoutDir) }
    Write-Log ('SITEF_DLL={0}' -f $SITEF_DLL)
    Write-Log ('MYSQL_DLL={0}' -f $script:MysqlDll)
}

function Invoke-Login {
    if ($Auto) {
        $script:LogHabilitado = $true
        Write-Log 'LOGIN_MODO=AUTO (em massa, sem login) LOG_ENABLED=True'
        return
    }
    $esperada = Get-SenhaDia
    while ($true) {
        $v = Ask-DoisCampos 'Acesso' 'Login' 'Senha' '' 'Entrar'
        if ($null -eq $v) { Stop-Cancelado }
        $login = ($v[0] -replace '\s', '').ToUpper()
        Write-Log ('LOGIN_INFORMADO={0}' -f $login)
        if ($login -ne 'HIPCOM' -and $login -ne 'LOG') { Show-Mensagem 'Login inválido. Use HIPCOM ou LOG.' 'erro'; continue }
        if ($v[1] -ne $esperada) { Show-Mensagem 'Senha incorreta.' 'erro'; continue }
        $script:LogHabilitado = ($login -eq 'LOG')
        Write-Log ('LOGIN_MODO={0} LOG_ENABLED={1}' -f $login, $script:LogHabilitado)
        return
    }
}

function Confirm-CaixaFechado {
    $procs = @(Get-Process -Name 'Checkout' -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { Write-Log 'CHECKOUT_EM_EXECUCAO=0'; return }
    Write-Log ('CHECKOUT_EM_EXECUCAO={0}' -f $procs.Count)
    # Em massa so fecha o caixa com -FecharCheckout (quem roda pelo servidor
    # confirma caixa por caixa); sem ele, adia (pode haver venda em andamento).
    if ($Auto -and -not $FecharCheckout) { Stop-Auto 'ADIADO_CHECKOUT_ABERTO' 3 'Checkout aberto: instalação adiada para a próxima execução.' }
    if ($Auto) { Write-Log 'CHECKOUT: fechando (-FecharCheckout)' }
    elseif (-not (Ask-SimNao "O Checkout está aberto e precisa ser fechado para o teste.`r`n`r`nFechar o Checkout agora?")) { Stop-Cancelado }
    foreach ($p in $procs) { try { [void]$p.CloseMainWindow() } catch { } }
    for ($i = 0; $i -lt 20; $i++) {
        if (@(Get-Process -Name 'Checkout' -ErrorAction SilentlyContinue).Count -eq 0) { break }
        Start-Sleep -Milliseconds 500
    }
    foreach ($p in @(Get-Process -Name 'Checkout' -ErrorAction SilentlyContinue)) {
        Write-Log ('CHECKOUT_KILL pid={0}' -f $p.Id)
        try { $p.Kill(); [void]$p.WaitForExit(5000) } catch { }
    }
    if (@(Get-Process -Name 'Checkout' -ErrorAction SilentlyContinue).Count -gt 0) { Stop-ComErro 'Não foi possível fechar o Checkout. Feche-o e rode de novo.' }
    $script:CheckoutFoiFechado = $true
}

function Read-DadosPdv {
    $l = @(Get-Content -LiteralPath $INTEGRACAO_INI)
    $caixa = Get-Digitos (Get-Linha $l 5)
    if (-not $caixa) { Stop-ComErro ('Número do caixa não encontrado no ' + $INTEGRACAO_INI + ' (linha 6).') }
    $script:NumCaixa = [string][int64]$caixa
    $script:CnpjIni = Get-Digitos (Get-Linha $l 6)
    Write-Log ('NUM_CAIXA={0}' -f $script:NumCaixa)

    $cfg = Read-ConfigBanco
    if (-not $cfg.Host -or -not $cfg.Banco) { Stop-ComErro ('Dados do banco incompletos em ' + $cfg.Origem) }
    $script:DbHost = $cfg.Host
    $script:DbPorta = $cfg.Porta
    $script:DbUsuario = $cfg.Usuario
    $script:DbSenha = $cfg.Senha
    $script:DbBanco = $cfg.Banco
    $script:LojaChecksup = $cfg.Loja
    Write-Log ('DB_ORIGEM={0}' -f $cfg.Origem)
    Write-Log ('MYSQL_HOST={0} MYSQL_PORT={1} MYSQL_DB={2} MYSQL_USER={3} MYSQL_PASS={4} LOJA={5}' -f $cfg.Host, $cfg.Porta, $cfg.Banco, $cfg.Usuario, (Get-Mascara $cfg.Senha), $cfg.Loja)
}

function Connect-Banco {
    Import-Nativo
    $script:Db = New-Object TlsMyDb -ArgumentList $script:MysqlDll
    $erro = ''
    try {
        $script:Db.Conectar($script:DbHost, [uint32]$script:DbPorta, $script:DbUsuario, $script:DbSenha, $script:DbBanco)
        Write-Log 'MYSQL_CONECTADO=1 (credencial padrão)'
        return
    } catch { $erro = Get-MsgErro $_; Write-Log ('MYSQL_CONEXAO_FALHOU: {0}' -f $erro) }

    if ($Auto) {
        $script:Db = $null
        Stop-ComErro ('Não foi possível entrar no banco {0} ({1}): {2}' -f $script:DbBanco, $script:DbHost, $erro)
    }
    while ($true) {
        $texto = "Banco de dados`r`nNão foi possível entrar no banco {0} ({1}).`r`nMotivo: {2}`r`nInforme o usuário e a senha do MySQL." -f $script:DbBanco, $script:DbHost, $erro
        $v = Ask-DoisCampos $texto 'Usuário' 'Senha' $script:DbUsuario 'Conectar'
        if ($null -eq $v) { Stop-Cancelado }
        $script:DbUsuario = $v[0].Trim()
        $script:DbSenha = $v[1]
        try {
            $script:Db.Conectar($script:DbHost, [uint32]$script:DbPorta, $script:DbUsuario, $script:DbSenha, $script:DbBanco)
            Write-Log ('MYSQL_CONECTADO=1 (informado) user={0}' -f $script:DbUsuario)
            return
        } catch { $erro = Get-MsgErro $_; Write-Log ('MYSQL_CONEXAO_FALHOU: {0}' -f $erro) }
    }
}

function Confirm-Estrutura {
    $t = Invoke-Db ("SHOW TABLES LIKE '{0}'" -f $TLS_TABLE) -Escalar
    Write-Log ('MYSQL_TABLE_{0}={1}' -f $TLS_TABLE, $t)
    if ($t -ne $TLS_TABLE) { Stop-ComErro ('A tabela {0} não existe no banco {1}.' -f $TLS_TABLE, $script:DbBanco) }
}

function Read-Identificacao {
    $reg = $null
    if (Test-Path -LiteralPath $PDVCTR_DBF) {
        try { $reg = Read-Dbf $PDVCTR_DBF } catch { Write-Log ('WARN: falha ao ler pdvctr.dbf: {0}' -f $_) }
    } else { Write-Log 'WARN: pdvctr.dbf ausente' }

    $cnpj = ''; $idTef = ''; $ip = ''; $nome = ''
    if ($reg) {
        $cnpj = Get-Digitos $reg['EMPRCGC']
        $idTef = Get-Digitos $reg['CODEMPTEF']
        $ip = $reg['IPSERVTEF']
        $nome = $reg['EMPRNOM']
        Write-Log ('PDVCTR_DBF: EMPRCGC={0} CODEMPTEF={1} IPSERVTEF={2} LOJA={3}' -f $cnpj, $idTef, $ip, $reg['LOJA'])
    }
    if (-not $cnpj) { $cnpj = $script:CnpjIni }
    if (-not $cnpj) { try { $cnpj = Get-Digitos (Invoke-Db 'SELECT ctremprcgc FROM pdvctr LIMIT 1' -Escalar) } catch { } }
    if (-not $idTef) { try { $idTef = Get-Digitos (Invoke-Db 'SELECT ctrcodemptef FROM pdvctr LIMIT 1' -Escalar) } catch { } }
    if (-not $ip) { $ip = '127.0.0.1' }

    if (-not $cnpj) { Stop-ComErro 'CNPJ da loja não encontrado.' }
    if ($cnpj.Length -lt 14) { $cnpj = $cnpj.PadLeft(14, '0') }
    if ($cnpj.Length -ne 14) { Stop-ComErro ('CNPJ inválido: ' + $cnpj) }
    if (-not $idTef) { Stop-ComErro 'Número Fiserv da loja não encontrado (CODEMPTEF no pdvctr).' }

    $script:CnpjLoja = $cnpj
    $script:IdLojaTef = [string][int64]$idTef
    $script:IpSiTef = $ip.Trim()
    $script:LojaExibicao = ($nome -replace '\s*\(.*$', '' -replace '\s+', ' ').Trim().ToUpper()
    $script:IdTerm = 'CK' + $script:NumCaixa.PadLeft(6, '0')
    $script:IdLojaFmt = $script:IdLojaTef.PadLeft(8, '0')
    $script:ParmsCli = '[ParmsClient=1={0};2={1}]' -f $script:CnpjLoja, $CNPJ_SH_FIX
    Write-Log ('IDTERM={0} IDLOJA={1} PARMS={2} IP_SITEF={3} LOJA_EXIBICAO={4}' -f $script:IdTerm, $script:IdLojaFmt, $script:ParmsCli, $script:IpSiTef, $script:LojaExibicao)
}

function Get-TokenBanco {
    $v = Invoke-Db ('SELECT {0} FROM {1} WHERE tlsloja={2} AND {3}={4} LIMIT 1' -f $TLS_COL_TOKEN, $TLS_TABLE, $TLS_LOJA, $TLS_COL_CAIXA, $script:NumCaixa) -Escalar
    if ($null -eq $v) { return '' }
    return ($v -replace '\s', '')
}

function Save-EstadoOriginal {
    try { $script:OrigToken = Get-TokenBanco }
    catch { Stop-ComErro ('Não foi possível ler o token atual no banco: ' + $_) }
    $script:OrigTokenExiste = [bool]$script:OrigToken
    Write-Log ('ORIG_TOKEN_EXISTS={0} ORIG_TOKEN={1}' -f $script:OrigTokenExiste, (Get-Mascara $script:OrigToken))

    $script:OrigIniExiste = Test-Path -LiteralPath $CONFITLS_INI
    if ($script:OrigIniExiste) {
        $script:OrigIniBackup = Join-Path $script:TmpDir 'CONFITLS.INI.backup'
        try { Copy-Item -LiteralPath $CONFITLS_INI -Destination $script:OrigIniBackup -Force }
        catch { Stop-ComErro ('Não foi possível copiar o CONFITLS.INI atual: ' + $_) }
    }
    Write-Log ('ORIG_CONFITLS_EXISTS={0}' -f $script:OrigIniExiste)
    foreach ($c in $CTRL_CANDIDATOS) { Write-Log ('ORIG_CTRL {0} existe={1}' -f $c, (Test-Path -LiteralPath $c)) }

    $script:RollbackOn = $true
    $script:TokenAtual = $script:OrigToken
}

function Read-ConfiTls {
    $r = @{ Existe = $false; Secao = $false; Tipo = ''; Url = ''; Token = '' }
    if (-not (Test-Path -LiteralPath $CONFITLS_INI)) { return $r }
    $r.Existe = $true
    foreach ($linha in @(Get-Content -LiteralPath $CONFITLS_INI)) {
        $x = ([string]$linha).Trim()
        if ($x -eq '[ConfiguracaoTLS]') { $r.Secao = $true }
        elseif ($x -match '^TipoComunicacaoExterna=(.*)$' -and -not $r.Tipo) { $r.Tipo = ($matches[1] -replace '\s', '') }
        elseif ($x -match '^URLTLS=(.*)$' -and -not $r.Url) { $r.Url = ($matches[1] -replace '\s', '') }
        elseif ($x -match '^TokenRegistro=(.*)$' -and -not $r.Token) { $r.Token = ($matches[1] -replace '\s', '') }
    }
    return $r
}

function Write-ConfiTls {
    $conteudo = "[ConfiguracaoTLS]`r`nTipoComunicacaoExterna=TLSGWP`r`nURLTLS=$URL_TLS`r`nTokenRegistro=$($script:TokenTls)`r`n"
    $tmp = $CONFITLS_INI + '.tmp'
    [IO.File]::WriteAllText($tmp, $conteudo, (New-Object Text.ASCIIEncoding))
    if (Test-Path -LiteralPath $CONFITLS_INI) { Remove-Item -LiteralPath $CONFITLS_INI -Force }
    Move-Item -LiteralPath $tmp -Destination $CONFITLS_INI -Force
    $script:Alterou = $true
    Write-Log ('CONFITLS_INI={0} TOKEN={1}' -f $CONFITLS_INI, (Get-Mascara $script:TokenTls))
}

function Write-TokenMysql {
    $where = 'tlsloja={0} AND {1}={2}' -f $TLS_LOJA, $TLS_COL_CAIXA, $script:NumCaixa
    $cnt = Invoke-Db ('SELECT COUNT(*) FROM {0} WHERE {1}' -f $TLS_TABLE, $where) -Escalar
    Write-Log ('PDVTLS_COUNT={0}' -f $cnt)
    if ([int]$cnt -gt 1) { Write-Log ('WARN: registros duplicados em pdvtls para caixa {0}' -f $script:NumCaixa) }
    try {
        $script:Alterou = $true
        [void](Invoke-Db 'START TRANSACTION' -SemRetentar)
        [void](Invoke-Db ('DELETE FROM {0} WHERE {1}' -f $TLS_TABLE, $where) -SemRetentar)
        [void](Invoke-Db ("INSERT INTO {0} (tlsloja, {1}, {2}) VALUES ({3}, {4}, '{5}')" -f $TLS_TABLE, $TLS_COL_CAIXA, $TLS_COL_TOKEN, $TLS_LOJA, $script:NumCaixa, $script:TokenTls) -SemRetentar)
        [void](Invoke-Db 'COMMIT' -SemRetentar)
    } catch {
        try { [void](Invoke-Db 'ROLLBACK' -SemRetentar) } catch { }
        throw ('erro ao gravar na tabela pdvtls: ' + $_)
    }
    $v = Invoke-Db ("SELECT COUNT(*) FROM {0} WHERE {1} AND {2}='{3}'" -f $TLS_TABLE, $where, $TLS_COL_TOKEN, $script:TokenTls) -Escalar
    Write-Log ('MYSQL_POST_INSERT_VERIFY_COUNT={0}' -f $v)
    if ([int]$v -lt 1) { throw 'o token não ficou gravado na tabela pdvtls' }
}

function Confirm-Gravacoes {
    $where = 'tlsloja={0} AND {1}={2}' -f $TLS_LOJA, $TLS_COL_CAIXA, $script:NumCaixa
    $cnt = Invoke-Db ("SELECT COUNT(*) FROM {0} WHERE {1} AND {2}='{3}'" -f $TLS_TABLE, $where, $TLS_COL_TOKEN, $script:TokenTls) -Escalar
    Write-Log ('VALIDATE_PDVTLS_COUNT={0}' -f $cnt)
    if ([int]$cnt -lt 1) { throw 'token não encontrado na tabela pdvtls' }
    $c = Read-ConfiTls
    Write-Log ('VALIDATE_CONFITLS existe={0} secao={1} tipo={2} url={3} token={4}' -f $c.Existe, $c.Secao, $c.Tipo, $c.Url, (Get-Mascara $c.Token))
    if (-not $c.Existe) { throw 'o CONFITLS.INI não existe' }
    if (-not $c.Secao) { throw 'CONFITLS.INI sem a seção [ConfiguracaoTLS]' }
    if ($c.Tipo -ne 'TLSGWP') { throw 'CONFITLS.INI com TipoComunicacaoExterna diferente de TLSGWP' }
    if ($c.Url -ne $URL_TLS) { throw ('CONFITLS.INI com URLTLS diferente de ' + $URL_TLS) }
    if ($c.Token -ne $script:TokenTls) { throw 'token do CONFITLS.INI diferente do token do banco' }
}

function Remove-ControleTls {
    foreach ($c in $CTRL_CANDIDATOS) {
        if (Test-Path -LiteralPath $c) {
            Write-Log ('TLS_CONTROL_REMOVENDO={0}' -f $c)
            Remove-Item -LiteralPath $c -Recurse -Force
            if (Test-Path -LiteralPath $c) { throw ('não foi possível apagar ' + $c) }
        }
    }
}

function Switch-Gsurf {
    if (Test-Path -LiteralPath $CONFITLS_INI) {
        Copy-Item -LiteralPath $CONFITLS_INI -Destination $CONFITLS_BKP_INI -Force
        Remove-Item -LiteralPath $CONFITLS_INI -Force
        Write-Log ('CONFITLS_BKP_GERADO={0}' -f $CONFITLS_BKP_INI)
    } else {
        Write-Log 'CONFITLS_INI ausente (já em GSurf)'
    }
    if (Test-Path -LiteralPath $CONFITLS_INI) { throw 'o CONFITLS.INI continua na pasta' }
}

# Roda o teste num PowerShell 32-bit novo (DLL carregada do zero, como o
# restart do servico no Linux). O filho escreve PCT/LOG/RESULT num arquivo.
function Invoke-TesteSiTef([string]$modo, [int]$pctIni, [int]$pctMax) {
    $st = Join-Path $script:TmpDir ('teste_{0}_{1}.txt' -f $modo, (Get-Date -Format 'HHmmssfff'))
    $cn = $st + '.cancelar'
    [IO.File]::WriteAllText($st, '')
    $psExe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $a = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Teste -Modo {1} -IpSiTef "{2}" -IdLoja "{3}" -IdTerm "{4}" -Parms "{5}" -Status "{6}" -Cancelar "{7}" -PctIni {8} -PctMax {9} -TimeoutSeg {10} -CheckoutDir "{11}"' -f `
        $script:SelfPath, $modo, $script:IpSiTef, $script:IdLojaFmt, $script:IdTerm, $script:ParmsCli, $st, $cn, $pctIni, $pctMax, $TimeoutSeg, $CheckoutDir
    Write-LogSep
    Write-Log ('TESTE_{0}: iniciando processo de teste' -f $modo)

    $psi = New-Object Diagnostics.ProcessStartInfo($psExe, $a)
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $CheckoutDir
    $p = [Diagnostics.Process]::Start($psi)
    # Guardados para o Ctrl+C (finally do main) encerrar o teste com Finaliza.
    $script:ProcTeste = $p
    $script:CancelarArq = $cn

    $res = @{ Codigo = -1; Msg = ''; Util = ''; Ultima = ''; Cancelado = $false }
    $lidos = 0
    $fim = $false
    while (-not $fim) {
        $fim = $p.HasExited
        # le linhas novas do arquivo de status
        try {
            $fs = New-Object IO.FileStream($st, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try {
                if ($fs.Length -gt $lidos) {
                    [void]$fs.Seek($lidos, [IO.SeekOrigin]::Begin)
                    $buf = New-Object byte[] ([int]($fs.Length - $lidos))
                    [void]$fs.Read($buf, 0, $buf.Length)
                    $txt = [Text.Encoding]::UTF8.GetString($buf)
                    $ult = $txt.LastIndexOf("`n")
                    if ($ult -ge 0) {
                        $lidos += [Text.Encoding]::UTF8.GetByteCount($txt.Substring(0, $ult + 1))
                        foreach ($linha in ($txt.Substring(0, $ult + 1) -split "`r?`n")) {
                            if (-not $linha) { continue }
                            $pt = $linha.Split('|')
                            if ($pt[0] -eq 'PCT') { Set-Progresso ([int]$pt[1]) $script:Rotulo }
                            elseif ($pt[0] -eq 'LOG') { Write-Log ('SITEF[{0}] {1}' -f $modo, $linha.Substring(4)) }
                            elseif ($pt[0] -eq 'RESULT') {
                                $res.Codigo = [int]$pt[1]
                                if ($pt.Count -gt 2) { $res.Msg = $pt[2] }
                                if ($pt.Count -gt 3) { $res.Util = $pt[3] }
                                if ($pt.Count -gt 4) { $res.Ultima = $pt[4] }
                                Write-Log ('SITEF[{0}] RESULT codigo={1} msg={2}' -f $modo, $res.Codigo, $res.Msg)
                            }
                        }
                    }
                }
            } finally { $fs.Close() }
        } catch { }

        if (-not $fim) { Start-Sleep -Milliseconds 150 }
    }
    $script:ProcTeste = $null
    if ($res.Codigo -eq -1) {
        $res.Codigo = 90
        $res.Msg = 'O teste terminou sem resultado (código {0})' -f $p.ExitCode
        Write-Log $res.Msg
    }
    if ($res.Codigo -eq 99) { $res.Cancelado = $true }
    return $res
}

function Invoke-RetornoGsurf([bool]$falhaEhFatal) {
    Set-Progresso 60 'Voltando para GSurf'
    try { Switch-Gsurf }
    catch {
        Write-Log ('WARN: falha ao alterar para GSurf: {0}' -f $_)
        if ($falhaEhFatal) { Stop-ComErro ('Falha ao voltar para GSurf: ' + $_) }
    }
    Set-Progresso 64 'Configuração GSurf pronta'
    $script:Rotulo = 'Testando a comunicação (GSurf)'
    $r = Invoke-TesteSiTef 'GSURF' 65 95
    if ($r.Cancelado) { Stop-Cancelado }
    if ($r.Codigo -eq 0) {
        Write-Log 'RESULTADO_FINAL: modo=GSurf ok=1'
        Show-Final 'Comunicação OK | Servidor Ativo | PDV em modo GSurf' $true
    } else {
        $m = $r.Util
        if (-not $m) { $m = $r.Ultima }
        if (-not $m) { $m = $r.Msg }
        if (-not $m) { $m = 'Sem retorno' }
        Write-Log ('RESULTADO_FINAL: modo=GSurf ok=0 msg={0}' -f $m)
        Show-Final ('Falha na comunicação | {0} | PDV em modo GSurf' -f $m) $false
    }
}

function Invoke-TesteTls([int]$pctIni) {
    $script:Rotulo = 'Testando a comunicação (TLS)'
    $r = Invoke-TesteSiTef 'TLS' $pctIni 85
    if ($r.Cancelado) { Stop-Cancelado }
    $script:TestMsg = $r.Msg
    if ($r.Codigo -ne 0) {
        $script:AutoFalhaTeste = $true
        # Resultado definitivo do servidor: nao desfaz; operador decide (igual Linux).
        if ($r.Codigo -eq 21 -or $r.Codigo -eq 40) { $script:SkipRollback = $true }
        $m = $r.Msg
        if (-not $m) { $m = 'Falha na comunicação' }
        Stop-ComErro $m
    }
}

# =========================================================
# MAIN
# =========================================================

# Fluxo em massa: sem perguntas. O token vem do pdvtls (cadastrado no
# Checksup); o script nao grava token no banco, so o CONFITLS.INI.
function Invoke-PrincipalAuto {
    Write-Log ('MODO=AUTO FORCAR={0} ADMIN={1}' -f [bool]$Forcar, (Test-Admin))
    Read-DadosPdv
    Connect-Banco
    Confirm-Estrutura
    Read-Identificacao

    # Token enviado pelo servidor: arquivo lido e apagado na hora (nao fica
    # na linha de comando nem no disco).
    $tokenNovo = ''
    if ($TokenArquivo) {
        try {
            $tokenNovo = ([IO.File]::ReadAllText($TokenArquivo)) -replace '\s', ''
        } catch { Stop-Auto 'ERRO' 1 ('Não foi possível ler o arquivo do token: ' + $_) }
        finally { try { Remove-Item -LiteralPath $TokenArquivo -Force -ErrorAction SilentlyContinue } catch { } }
        Write-Log ('TOKEN_ARQUIVO={0}' -f (Get-Mascara $tokenNovo))
        if ($tokenNovo -notmatch $TOKEN_REGEX) {
            Stop-Auto 'TOKEN_INVALIDO' 1 'Token enviado fora do formato 0000-0000-0000-0000. Nada foi alterado.'
        }
    }

    try { $tb = Get-TokenBanco }
    catch { Stop-ComErro ('Não foi possível ler o token no banco: ' + $_) }
    $alvo = $tb
    if ($tokenNovo) { $alvo = $tokenNovo }
    if (-not $alvo) {
        Stop-Auto 'SEM_TOKEN' 2 ('Caixa {0} sem token no Checksup (Cadastros > Tokens TLS). Nada foi alterado.' -f $script:NumCaixa)
    }
    if ($alvo -notmatch $TOKEN_REGEX) {
        Stop-Auto 'TOKEN_INVALIDO' 1 ('Token do caixa {0} fora do formato 0000-0000-0000-0000. Nada foi alterado.' -f $script:NumCaixa)
    }
    $script:TokenTls = $alvo
    $gravarBanco = ($tokenNovo -and $tb -ne $tokenNovo)

    # Ja instalado e testado com este token: nao mexe (roda a cada boot).
    $c = Read-ConfiTls
    $iniOk = ($c.Existe -and $c.Secao -and $c.Tipo -eq 'TLSGWP' -and $c.Url -eq $URL_TLS -and $c.Token -eq $alvo)
    $marca = ''
    if (Test-Path -LiteralPath $AUTO_OK_FILE) { try { $marca = ([IO.File]::ReadAllText($AUTO_OK_FILE)).Trim() } catch { } }
    Write-Log ('AUTO_ESTADO ini_ok={0} marca_ok={1} gravar_banco={2}' -f $iniOk, ($marca -eq $alvo), $gravarBanco)
    if ($iniOk -and $marca -eq $alvo -and -not $gravarBanco -and -not $Forcar) {
        $script:AutoResultado = 'JA_INSTALADO'
        $script:MsgFinal = 'TLS já instalado e testado com este token.'
        Write-Log 'AUTO: nada a fazer'
        Exit-Script 0
    }

    Confirm-CaixaFechado
    Save-EstadoOriginal

    $script:Rotulo = 'Testando a comunicação (TLS)'
    Start-Progresso
    if ($gravarBanco) {
        Set-Progresso 15 'Gravando o token no banco'
        try { Write-TokenMysql } catch { Stop-ComErro ('Falha ao gravar o token no banco: ' + $_) }
    }
    if ($iniOk) {
        # CONFITLS.INI ja aponta para este token (ex.: veio pelo ALTVPN do
        # Checksup): so testa, sem apagar o controle da CliSiTef.
        $script:ModoTokenAtual = $true
        Write-Log 'MODO=auto_teste_token_atual'
        Set-Progresso 20 'Configuração TLS já presente'
        try { Confirm-Gravacoes } catch { Stop-ComErro ('Falha ao conferir a configuração TLS: ' + $_) }
        Invoke-TesteTls 25
    } else {
        Write-Log 'MODO=auto_instalacao'
        Set-Progresso 22 'Criando o CONFITLS.INI'
        try { Write-ConfiTls } catch { Stop-ComErro ('Falha ao criar o CONFITLS.INI: ' + $_) }
        Set-Progresso 28 'Conferindo a configuração'
        try { Confirm-Gravacoes; Remove-ControleTls } catch { Stop-ComErro ('Falha ao conferir a configuração TLS: ' + $_) }
        Set-Progresso 33 'Configuração pronta'
        Invoke-TesteTls 35
    }

    # Invoke-TesteTls so volta aqui com Servidor Ativo.
    $script:RollbackOn = $false
    $script:AutoResultado = 'OK'
    Write-Log ('RESULTADO_FINAL: modo=TLS ok=1 msg={0}' -f $script:TestMsg)
    Show-Final ('Comunicação OK | {0} | PDV em modo TLS' -f $script:TestMsg) $true
}

function Invoke-Principal {
    Write-LogSep
    Write-Log 'INICIO DA EXECUÇÃO DO INSTALATLS (Windows)'
    Write-Log ('SCRIPT={0}' -f $script:SelfPath)
    Write-Log ('CHECKOUT_DIR={0}' -f $CheckoutDir)
    Write-Log ('USUARIO_EXECUCAO={0}' -f [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    Write-Log ('PS_VERSION={0} PROCESSO_32BIT={1}' -f $PSVersionTable.PSVersion, ([IntPtr]::Size -eq 4))
    Write-Log ('CHECKSUP_INI={0}' -f $script:ChecksupIniUsado)

    Confirm-Arquivos
    Invoke-Login
    if ($Auto) {
        Invoke-PrincipalAuto
        return
    }
    Confirm-CaixaFechado
    Read-DadosPdv
    Connect-Banco
    Confirm-Estrutura
    Read-Identificacao
    Save-EstadoOriginal

    if ($script:TokenAtual) {
        Write-Titulo 'Token TLS'
        Write-Campo 'Token atual' $script:TokenAtual
        Write-Host ''
        $e = Ask-Opcao '' @('Cadastrar um novo token', 'Testar o token atual')
        Write-Log ('TOKEN_ESCOLHA={0}' -f $e)
        if ($e -eq 'Testar o token atual') { $script:ModoTokenAtual = $true; $script:TokenTls = $script:TokenAtual }
        elseif ($e -eq 'Cadastrar um novo token') { $script:ModoTokenAtual = $false }
        else { Stop-Cancelado }
    } else {
        Write-Log 'FLUXO=sem_token_existente'
    }

    if (-not $script:ModoTokenAtual) {
        Write-Titulo 'Identificação do PDV'
        Write-Campo 'Loja' $script:LojaExibicao
        Write-Campo 'Caixa' $script:NumCaixa
        Write-Campo 'Número Fiserv' $script:IdLojaFmt
        Write-Campo 'CNPJ' (Format-Cnpj $script:CnpjLoja)
        Write-Log ('UI_IDENTIFICACAO loja={0} caixa={1} fiserv={2} cnpj={3}' -f $script:LojaExibicao, $script:NumCaixa, $script:IdLojaFmt, $script:CnpjLoja)
        if (-not (Ask-SimNao 'Os dados estão corretos?')) { Stop-Cancelado }
        while ($true) {
            Write-Titulo 'Novo token TLS'
            $t = Ask-Texto 'Formato: 0000-0000-0000-0000' 'Token:'
            $t = $t -replace '\s', ''
            Write-Log ('TOKEN_INFORMADO={0}' -f (Get-Mascara $t))
            if ($t -match $TOKEN_REGEX) { $script:TokenTls = $t; break }
            Show-Mensagem 'Token inválido. Use o formato 0000-0000-0000-0000.' 'erro'
        }
    }

    $script:Rotulo = 'Testando a comunicação (TLS)'
    Start-Progresso

    if ($script:ModoTokenAtual) {
        Write-Log 'MODO=teste_token_atual'
        Set-Progresso 8 'Conferindo a configuração atual'
        try {
            $tb = Get-TokenBanco
            if ($tb -notmatch $TOKEN_REGEX) { throw 'token do banco fora do formato 0000-0000-0000-0000' }
            $script:TokenTls = $tb
            $c = Read-ConfiTls
            if (-not $c.Existe -or -not $c.Secao -or $c.Tipo -ne 'TLSGWP' -or $c.Url -ne $URL_TLS -or $c.Token -ne $script:TokenTls) {
                Write-Log 'AÇÃO: recriando CONFITLS.INI com conteúdo íntegro'
                Write-ConfiTls
            }
            Confirm-Gravacoes
        } catch { Stop-ComErro ('Falha ao conferir a configuração TLS: ' + $_) }
        Invoke-TesteTls 20
    } else {
        Write-Log 'MODO=cadastro_novo_token'
        Set-Progresso 15 'Gravando o token no banco'
        try { Write-TokenMysql } catch { Stop-ComErro ('Falha ao gravar o token no banco: ' + $_) }
        Set-Progresso 22 'Criando o CONFITLS.INI'
        try { Write-ConfiTls } catch { Stop-ComErro ('Falha ao criar o CONFITLS.INI: ' + $_) }
        Set-Progresso 28 'Conferindo a configuração'
        try { Confirm-Gravacoes; Remove-ControleTls } catch { Stop-ComErro ('Falha ao conferir a configuração TLS: ' + $_) }
        Set-Progresso 33 'Configuração pronta'
        Invoke-TesteTls 35
    }

    $script:RollbackOn = $false

    if (Ask-SimNao ('Teste TLS: ' + $script:TestMsg + "`r`n`r`nVoltar o PDV para GSurf?")) {
        Invoke-RetornoGsurf $true
    } elseif ($script:TestMsg -eq 'Servidor Ativo') {
        Show-Final ('Comunicação OK | {0} | PDV em modo TLS' -f $script:TestMsg) $true
    } else {
        Show-Final ('Falha na comunicação | {0} | PDV em modo TLS' -f $script:TestMsg) $false
    }
}

Confirm-Ambiente

$script:ChecksupIniUsado = $ChecksupIni
if (-not $script:ChecksupIniUsado) { $script:ChecksupIniUsado = Find-ChecksupIni }

$novo = $false
$script:Mutex = New-Object Threading.Mutex($true, 'Global\InstalaTLS', [ref]$novo)
try { $Host.UI.RawUI.WindowTitle = 'InstalaTLS' } catch { }

if (-not $novo) {
    Write-Host 'O InstalaTLS já está aberto em outra janela.' -ForegroundColor Red
    if ($Auto) { exit 5 }
    try { [void](Read-Host 'Pressione Enter para fechar') } catch { }
    exit 1
}

Write-Host ''
Write-Faixa 'InstalaTLS - PDV Windows' 'Blue' 'White'
Write-Dica ('Checkout: {0}' -f $CheckoutDir)
Write-Dica 'Ctrl+C cancela a qualquer momento.'

$script:TmpDir = Join-Path $env:TEMP ('InstalaTLS_' + $PID)
[void](New-Item -ItemType Directory -Path $script:TmpDir -Force)
$script:Audit = Join-Path $script:TmpDir 'audit.log'
$script:RollbackOn = $false
$script:SkipRollback = $false
$script:ModoTokenAtual = $false
$script:LogHabilitado = $false
$script:CancelarPedido = $false
$script:CheckoutFoiFechado = $false
$script:TestMsg = ''
$script:ProgressoAtivo = $false
$script:Saindo = $false
$script:AutoResultado = ''
$script:AutoFalhaTeste = $false
$script:MsgFinal = ''
$script:Alterou = $false

try {
    Invoke-Principal
    Exit-Script 0
} catch {
    $e = Get-MsgErro $_
    Write-Log ('EXCECAO_NAO_TRATADA: {0}' -f $e)
    Stop-ComErro ('Erro inesperado: ' + $e)
} finally {
    # Ctrl+C: o PowerShell interrompe e cai aqui sem passar pelo Exit-Script.
    if (-not $script:Saindo) {
        Write-Log 'SINAL: interrupção (Ctrl+C)'
        try { Close-Progresso } catch { }
        Write-Host ''
        Write-Faixa 'CANCELADO' 'DarkYellow' 'Black'
        # Teste em andamento: pede Finaliza a CliSiTef; encerra se nao responder.
        $pt = $script:ProcTeste
        if ($pt -and -not $pt.HasExited) {
            Write-Linhas 'Encerrando o teste de comunicação...' 'Yellow'
            try { [IO.File]::WriteAllText($script:CancelarArq, '1') } catch { }
            try { if (-not $pt.WaitForExit(15000)) { $pt.Kill(); Write-Log 'TESTE: processo encerrado à força' } } catch { }
        }
        if ($script:RollbackOn -and -not $script:SkipRollback) {
            Invoke-Rollback
            Write-Linhas 'A configuração anterior foi restaurada.' 'Yellow'
        } elseif ($script:SkipRollback) {
            Write-Linhas 'A configuração TLS gravada foi mantida.' 'Yellow'
        } else {
            Write-Linhas 'Nada foi alterado.' 'Yellow'
        }
        if ($script:LogHabilitado) {
            try { Copy-Item -LiteralPath $script:Audit -Destination $FINAL_LOG_FILE -Force; Write-Linhas ('Log salvo em ' + $FINAL_LOG_FILE) 'Gray' } catch { }
        }
        if ($script:CheckoutFoiFechado) { Write-Linhas 'Abra o Checkout de novo pelo atalho de sempre.' 'Gray' }
        try { if ($script:Db) { $script:Db.Fechar() } } catch { }
        if ($script:TmpDir -and (Test-Path -LiteralPath $script:TmpDir)) { try { Remove-Item -LiteralPath $script:TmpDir -Recurse -Force } catch { } }
        try { if ($script:Mutex) { $script:Mutex.ReleaseMutex(); $script:Mutex.Close() } } catch { }
        # Janela fecha sozinha ao sair: da tempo de ler o aviso.
        if (-not $Auto) {
            Write-Dica 'Esta janela fecha em 10 segundos.'
            try { Start-Sleep -Seconds 10 } catch { }
        }
    }
}

# InstalaTLS - Servidor (instalação em massa nos PDVs Windows)

Instala o TLS (Fiserv) em vários PDVs a partir do servidor da loja, sem ir em cada caixa.
Um token para todos os caixas escolhidos; confirma caixa por caixa.

Em cada caixa: fecha o Checkout → grava o token (`pdvtls` + `CONFITLS.INI`) → prepara o
ambiente → testa a comunicação (função 110 da CliSiTef) → volta ao anterior se falhar →
reinicia o Windows (o Checkout volta sozinho).

## Instalar o atalho Ctrl+F10 (uma vez, no servidor)

```
powershell -NoP -EP Bypass -C "[Net.ServicePointManager]::SecurityProtocol=3072;iex (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/robertaobolivia-sudo/TLS/main/servidor/atalho-ctrl-f10.ps1')"
```

Cria `C:\InstalaTLS`, o atalho **InstalaTLS Servidor** na Área de Trabalho (Ctrl+F10) e abre
o `C:\InstalaTLS\pdvs.txt` para preencher (um IP ou nome de PDV por linha).

## Usar

1. Ctrl+F10 (baixa sempre a versão mais nova).
2. Usuário administrador dos PDVs (o mesmo em todos).
3. Token TLS (uma vez).
4. Lista dos PDVs: caixa, TLS atual, Checkout aberto/fechado, sem acesso.
5. Escolher: `1,3-5` ou `T` (todos). Para cada caixa: `S` instala, `N` pula, `P` para.
6. Resultado por caixa + relatório `.csv` em `C:\InstalaTLS`.

Requisitos: compartilhamento `C$` e WMI acessíveis nos PDVs (portas 445 e 135),
mesmo usuário administrador em todos.

## Arquivos

| Arquivo | O que é |
|---|---|
| `InstalaTLS-Servidor.ps1` | Roda no servidor; conecta nos PDVs e dispara a instalação |
| `TLS-Massa.ps1` | InstalaTLS com modo em massa (`-Auto -TokenArquivo -FecharCheckout -Reiniciar`) |
| `atalho-ctrl-f10.ps1` | Instala o atalho Ctrl+F10 |
| `InstalaTLS-Auto.cmd` | Alternativa: chamar no `checkout.bat` de cada PDV (token do Checksup) |
| `painel-tls.sql` | Consulta da tabela `pdvtlsstt` (resultado por caixa) |
| `pdvs.exemplo.txt` | Modelo da lista de PDVs |

## Códigos do `TLS-Massa.ps1 -Auto`

`0` TLS ok / já instalado · `2` sem token · `3` Checkout aberto (adiado) ·
`4` teste falhou e voltou ao anterior · `5` já em execução · `1` outro erro

Log em cada PDV: `C:\checkout\InstalaTLS.log` e `C:\checkout\InstalaTLS.status`.

O `TLS.ps1` da raiz (uso manual pelo técnico) não muda.

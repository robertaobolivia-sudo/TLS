-- Painel do InstalaTLS em massa (rodar no MySQL do servidor, banco dbhipcom)
-- Todos os caixas com token cadastrado ou que ja rodaram o script.

SELECT COALESCE(t.tlscaixa, s.stlcaixa)            AS caixa,
       IF(t.tlstoken IS NULL OR t.tlstoken = '', 'NAO', 'SIM') AS token_cadastrado,
       COALESCE(s.stlresultado, 'NUNCA RODOU')     AS resultado,
       s.stlmsg                                     AS mensagem,
       s.stlmaquina                                 AS maquina,
       s.stldatahora                                AS ultima_execucao
FROM pdvtls t
LEFT JOIN pdvtlsstt s ON s.stlloja = t.tlsloja AND s.stlcaixa = t.tlscaixa
UNION
SELECT s.stlcaixa, 'NAO', s.stlresultado, s.stlmsg, s.stlmaquina, s.stldatahora
FROM pdvtlsstt s
LEFT JOIN pdvtls t ON t.tlsloja = s.stlloja AND t.tlscaixa = s.stlcaixa
WHERE t.tlsid IS NULL
ORDER BY 1;

-- Resultados possiveis:
--   OK / JA_INSTALADO          TLS funcionando (teste 110 da CliSiTef = Servidor Ativo)
--   SEM_TOKEN / TOKEN_INVALIDO cadastrar em Checksup > Cadastros > Tokens TLS
--   ADIADO_CHECKOUT_ABERTO     tenta de novo na proxima abertura do PDV
--   FALHA_TESTE_REVERTIDO      teste falhou; PDV voltou para a configuracao anterior
--   ERRO / ERRO_REVERTIDO      ver C:\checkout\InstalaTLS.log no PDV

# Discos Afins - Mercado Livre OAuth PKCE

Modulo independente de autenticacao para o backend Python. Nao substitui o
frontend de catalogacao, nao consulta GTINs nem altera o processamento de lotes.
A ligacao ao backend de midias existente ainda deve ser feita usando a mesma
instancia OAuthClient; um processo separado nao compartilha os tokens em memoria.

## Implementado

- Authorization Code + PKCE S256 conforme RFC 7636.
- Verifier e state aleatorios novos por tentativa, state valido por dez minutos,
  consumido uma unica vez, inclusive em recusa. Validacao antes da troca por tokens.
- client_secret exclusivamente no ambiente do Python.
- POST form-urlencoded ao endpoint oficial e renovacao com refresh token.
- Sem retries automaticos em POST de troca/renovacao: codigos podem ser consumidos.
- Tokens somente em memoria; reiniciar exige nova autorizacao. Nao sao exportados.
- Callback sem logs de URL e respostas no-store. Nenhuma dependencia Python externa.
- Backend vinculado a 127.0.0.1, sem CORS e sem rota HTTP que exponha tokens.

## Testes offline

Na raiz local do projeto:

```powershell
& .\.venv\Scripts\python.exe -m unittest discover -s .\integracoes\mercadolivre -p 'test_*.py' -v
```

Pode usar Python 3.10+ instalado se ainda nao existir .venv. Os testes usam
credenciais ficticias e transporte simulado; nao comprovam aprovacao da aplicacao.

## Retorno HTTPS - pendencia antes do login real

O Mercado Livre exige redirect_uri HTTPS exatamente igual ao cadastrado.
O GitHub Pages hospeda apenas a apresentacao e NAO executa este backend Python.
Nao cadastre a pagina de apresentacao como callback deste modulo.

E necessario disponibilizar um endpoint HTTPS controlado por voce, no caminho
`/oauth/mercadolivre/callback`, que encaminhe esse caminho ao servidor Python local
na porta 8766 (por reverse proxy/tunel HTTPS configurado com seguranca), preservando
query e Host. Exponha SOMENTE esse caminho, nunca a pasta local, /status ou outros
servicos. O dominio final ainda nao foi escolhido neste projeto. Nenhum tunel e
instalado ou aberto por estes arquivos. Nao solicite a autorizacao real ate que
esse retorno exista e esteja cadastrado. Nao e necessario enviar segredos aqui.

## Configuracao e execucao real (depois de habilitar o callback)

```powershell
$env:ML_CLIENT_ID = Read-Host 'App ID'
$Segredo = Read-Host 'Client Secret' -AsSecureString
$Ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Segredo)
try {
    $env:ML_CLIENT_SECRET = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($Ptr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Ptr)
    Remove-Variable Segredo -ErrorAction SilentlyContinue
}
$env:ML_REDIRECT_URI = Read-Host 'URI HTTPS exata cadastrada, incluindo o caminho do callback'
try {
    & .\.venv\Scripts\python.exe .\integracoes\mercadolivre\oauth_pkce.py
} finally {
    Remove-Item Env:\ML_CLIENT_SECRET -ErrorAction SilentlyContinue
}
```

Opcionalmente defina ML_SCOPE com identificadores exatos aprovados no painel.
Nao adivinhe escopos. Se vazio, o provedor usa as permissoes atribuidas ao app.
Habilite Authorization Code, Refresh Token e PKCE S256 no painel.
O segredo existe no ambiente do processo Python e nao e exibido pelo modulo.

## Integracao futura ao processamento

Importe OAuthClient e Config no backend da aplicacao e mantenha uma unica instancia
por operador. Use start() para criar a URL, complete(query) no callback e
access_token() somente dentro do Python ao chamar os endpoints permitidos.
Nao envie o token ao JavaScript. Nao reutilize este servidor de diagnostico
como backend multiusuario sem sessoes, controle de acesso e armazenamento adequado.
Persistencia segura (por exemplo Windows Credential Manager), sessao do frontend,
configuracao HTTPS e testes reais sao etapas futuras, nao promessas deste pacote.

## Fontes

- https://developers.mercadolivre.com.br/pt_br/autenticacao-e-autorizacao
- https://www.rfc-editor.org/rfc/rfc7636

PKCE protege o codigo de autorizacao; nao concede permissoes adicionais nem garante
acesso a uma API de busca por GTIN. Isso depende do acesso liberado pelo provedor.

# CyberShield Scanner

CyberShield Scanner é um painel local para verificar a conectividade e a configuração de segurança de serviços web cadastrados. Cada execução reúne a resposta da porta TCP, o estado de HTTP e TLS, os cabeçalhos aplicáveis e uma ação sugerida para os pontos que merecem revisão. O painel guarda o histórico em SQLite e gera um PDF por execução.

![Painel do CyberShield com duas verificações de demonstração](docs/painel.png)

[Ver a tela de resultados](docs/verificacao.png) · [Abrir o relatório PDF](docs/relatorio-exemplo.pdf) · [Ler a documentação da comparação](docs/comparacao-tecnica.md)

## Experimente com o Docker

Com o Docker em execução e o Docker Compose disponível, rode o comando abaixo na pasta do projeto.

```sh
docker compose up --build --wait
```

Abra [o painel local](http://127.0.0.1:8080/). O Compose sobe o painel e um serviço HTTP com duas páginas de demonstração. O painel é publicado em `127.0.0.1:8080` e o servidor de demonstração fica na rede interna do Compose. O histórico fica no volume `audits`. Para parar os serviços e preservar os registros, use `docker compose down`.

### Execute com Python no Windows

Use Python 3.12 ou 3.14. Abra o PowerShell na pasta do projeto e instale as dependências em um ambiente virtual.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m cybershield.demo
```

Em outro PowerShell, na mesma pasta, inicie o painel e abra [o endereço local](http://127.0.0.1:8080/).

```powershell
.\.venv\Scripts\python.exe -m cybershield
```

Em Linux ou macOS, execute os mesmos comandos com `python3` para criar o ambiente e `.venv/bin/python` para usá-lo. Na execução direta, o histórico fica em `data/audits.sqlite3` por padrão.

### Compare as duas páginas

1. Selecione **Página padrão**, clique em **Verificar serviço** e abra os resultados. A página responde normalmente e deve gerar cinco pontos para revisão, um pelo uso de HTTP e quatro pelos cabeçalhos verificados.
2. Volte ao histórico e execute **Página configurada**. A página inclui os cabeçalhos verificados para HTML. Deve restar um ponto para revisão por usar HTTP na demonstração.
3. Na tela da execução, clique em **Baixar PDF**. O arquivo reúne o endereço cadastrado, o horário, os itens verificados e as ações sugeridas.

### Compare o mesmo endereço ao longo do tempo

Rode uma verificação inicial, ajuste a configuração do seu serviço e rode outra com o mesmo identificador e URL. A tela de resultados mostra quais critérios **Melhoraram**, **Pioraram** ou passaram a ter uma disponibilidade de evidência diferente. **Baixar JSON** exporta a execução, o identificador da referência e cada transição encontrada.

O exemplo técnico mostra duas verificações no mesmo endereço local. Quatro cabeçalhos foram adicionados entre as execuções e a indicação relativa ao uso de HTTP permaneceu. [Ver os detalhes, a captura e o JSON de exemplo](docs/comparacao-tecnica.md)

## O que cada item mede

| Item | Evidência | Como interpretar |
| --- | --- | --- |
| Conectividade TCP | Conexão à porta específica da URL e tempo observado | Uma conexão aceita confirma que a porta estava acessível a partir do painel naquele momento. |
| Resposta HTTP | Código de uma requisição `HEAD` na rota cadastrada | `2xx` permite avaliar os cabeçalhos. Para `3xx`, cadastre a rota canônica se quiser examiná-la. `4xx` ou `5xx` pedem revisão da rota, do acesso ou do serviço. |
| Transporte HTTPS | Esquema da URL cadastrada | Uma URL HTTP indica que a comunicação com essa rota usa texto claro. |
| Certificado TLS | Cadeia de confiança, nome do host e período de validade. O painel registra a versão negociada | Em HTTPS, um certificado que vence em até 30 dias gera um ponto para revisão. Se a validação falhar, a etapa HTTP fica como **Ignorado**. |
| `Strict-Transport-Security` | Um único `max-age` positivo em uma resposta HTTPS `2xx` | HSTS instrui navegadores compatíveis a usar HTTPS em futuras conexões. Valores duplicados ou cabeçalhos combinados merecem revisão. |
| `Content-Security-Policy` | Presença da política em uma resposta HTML `2xx` | Uma política presente merece análise contextual da sua cobertura e das fontes permitidas. |
| Política de incorporação | Heurística de `frame-ancestors` ou `X-Frame-Options` | A indicação ajuda a revisar quais páginas podem incorporar o conteúdo em um frame. |
| `X-Content-Type-Options` | Valor `nosniff` em uma resposta HTML `2xx` | O cabeçalho ajuda a fazer o navegador respeitar o tipo de conteúdo declarado. |
| `Referrer-Policy` | `no-referrer`, `same-origin`, `strict-origin` ou `strict-origin-when-cross-origin` | A política regula as informações de origem que o navegador compartilha em requisições. |

**Em ordem** significa que o critério implementado encontrou a evidência esperada. **Revisar** indica uma observação que pede decisão ou ajuste. **Falhou** indica uma etapa de conexão ou validação sem sucesso. **Ignorado** indica que o item não se aplica ou depende de uma etapa anterior. A contagem exibida no histórico soma os itens **Revisar** e **Falhou**. Ela serve para acompanhar ajustes de configuração. A confirmação de vulnerabilidades exige evidências adicionais. [Referência de cabeçalhos da OWASP](https://secure-headers-project.owasp.org/response-headers/)

As checagens refletem uma rota e um momento específicos. Cada execução começa manualmente e se limita ao serviço selecionado. A aplicação verifica a porta cadastrada, usa `HEAD` sem seguir redirecionamentos e mantém a validação TLS ativa. O escopo cobre inventário e configuração defensiva.

## Cadastre um serviço próprio

Copie `config/targets.json` para `config/targets.local.json` e edite a lista. Use apenas serviços que você opera ou está autorizado a verificar. O domínio abaixo é ilustrativo.

Cada destino precisa aparecer por nome exato em `CYBERSHIELD_ALLOWED_HOSTS`, com vírgulas entre os nomes. Para a demonstração fora do Docker, configure `CYBERSHIELD_ALLOWED_HOSTS=127.0.0.1` e `CYBERSHIELD_PRIVATE_CIDRS=127.0.0.1/32`. Redes internas autorizadas exigem as duas configurações. Link-local e endereços de metadados bloqueados pela política continuam inacessíveis. Os downloads JSON e PDF incluem `X-Report-SHA256` calculado sobre os bytes entregues.

```json
[
  {"id": "portal", "name": "Portal interno", "url": "https://portal.exemplo.test/status"}
]
```

O arquivo é lido na inicialização. Cadastre de 1 a 25 serviços, cada um com um `id` exclusivo, um nome e uma URL HTTP ou HTTPS. O endereço aceita uma porta explícita e um caminho fixo. URLs com credenciais, consulta ou fragmento são rejeitadas. Use uma rota HTML que responda a `HEAD` para verificar os cabeçalhos de página. Para certificados válidos emitidos por uma autoridade privada, informe o caminho para o pacote PEM de autoridades confiáveis ao iniciar o painel.

```powershell
$env:CYBERSHIELD_INVENTORY = (Resolve-Path .\config\targets.local.json).Path
# Para uma autoridade certificadora interna, defina também CYBERSHIELD_CA_BUNDLE.
.\.venv\Scripts\python.exe -m cybershield
```

No Docker, o perfil de demonstração lê `config/targets.docker.json`. Para um perfil próprio, monte o arquivo local em `/app/config/targets.docker.json` em modo somente leitura. Se usar uma autoridade privada, monte também o PEM e defina a variável com o caminho correspondente dentro do contêiner. O contêiner precisa conseguir resolver e alcançar o serviço a partir da própria rede.

| Variável | Padrão na execução direta |
| --- | --- |
| `CYBERSHIELD_INVENTORY` | `config/targets.json` |
| `CYBERSHIELD_DATABASE` | `data/audits.sqlite3` |
| `CYBERSHIELD_CA_BUNDLE` | Pacote de autoridades públicas usado pelo Requests |
| `CYBERSHIELD_TIMEZONE` | `America/Sao_Paulo` para o painel e o horário da execução no PDF |
| `CYBERSHIELD_BIND` / `CYBERSHIELD_PORT` | `127.0.0.1` / `8080` |

## Entenda o código

```mermaid
flowchart LR
    U[Navegador] --> F["Flask e Jinja"]
    I["Inventário JSON"] --> F
    F --> A["Verificador TCP, TLS e HTTP"]
    A --> S["Serviço cadastrado"]
    F --> D[(SQLite)]
    D --> R["Relatório PDF"]
    R --> U
```

| Arquivo | Responsabilidade |
| --- | --- |
| `cybershield/config.py` | Valida o inventário e separa a URL em esquema, host e porta. |
| `cybershield/audit.py` | Abre a conexão TCP, negocia TLS quando aplicável e classifica a resposta e os cabeçalhos do `HEAD`. |
| `cybershield/storage.py` | Salva todos os itens de uma execução em uma transação. Guarda o nome e a URL usados para manter o histórico caso o inventário mude. |
| `cybershield/comparison.py` | Compara os estados por código de verificação e distingue mudança de estado de mudança na disponibilidade da evidência. |
| `cybershield/web.py` | Valida o formulário, recebe o ID do serviço, executa uma verificação por vez e mostra as 20 execuções mais recentes. |
| `cybershield/report.py` | Renderiza o PDF com ReportLab a partir do registro salvo. O download reutiliza os resultados da execução. |
| `cybershield/demo.py` | Serve as duas páginas locais para você comparar a presença dos cabeçalhos. |

O formulário envia um identificador do inventário e um token CSRF. O servidor Flask recupera a URL pelo identificador, roda as verificações e redireciona para o registro criado. O histórico armazena a data em UTC, as observações e a contagem de pontos. O painel usa Waitress e foi pensado para uso local por um operador.

| Rota | Função |
| --- | --- |
| `GET /` | Mostra o inventário, os indicadores e o histórico recente. |
| `POST /runs` | Executa a verificação solicitada no formulário. |
| `GET /runs/<id>` | Mostra os itens de uma execução. |
| `GET /runs/<id>/report.pdf` | Baixa o PDF da execução. |
| `GET /runs/<id>/report.json` | Baixa a execução e sua comparação estruturada. |
| `GET /health` | Permite ao Compose verificar se o painel responde. |

## Testes e integração contínua

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
```

Os testes cobrem a validação do inventário, o fluxo do painel, a persistência, o PDF e respostas HTTP, incluindo redirecionamentos. Os testes TLS usam certificados descartáveis para verificar validade, confiança e nome. Cinco testes fazem essa negociação em memória e quatro exercitam a conexão HTTPS completa com um servidor de teste local. Se um filtro de rede inspecionar o HTTPS local e substituir os certificados de teste, execute o restante da suíte com `python -m pytest -q -m "not tls_loopback"` dentro do ambiente virtual.

O arquivo `.github/workflows/ci.yml` executa a suíte em Windows e Linux com Python 3.12 e 3.14. Um job separado faz o build via Compose e consulta a rota de saúde do painel.

## Publicação no GitHub

Crie um repositório vazio no GitHub e, na pasta do projeto, inicialize o Git. Substitua `URL_DO_REPOSITORIO` pela URL do seu repositório.

```sh
git init -b main
git add .
git commit -m "Adiciona CyberShield Scanner"
git remote add origin URL_DO_REPOSITORIO
git push -u origin main
```

O `.gitignore` já cobre o banco local, o ambiente virtual e o inventário privado no caminho sugerido. Na apresentação do projeto, demonstre a diferença entre as duas páginas, explique por que o uso de HTTP ainda aparece como ponto de revisão e abra o PDF gerado pelo painel.

## Ordem dos projetos do portfólio

| Prioridade | Projeto | Primeira versão |
| --- | --- | --- |
| 1 | **CyberShield Scanner** | Painel defensivo com inventário, verificações, histórico, PDF e testes. |
| 2 | **TestFlow** | Automatizar um fluxo de navegador com Selenium e Pytest, capturar evidências de falha e rodar a suíte no GitHub Actions. |
| 3 | **DataVision Analytics** | Importar CSV, validar e limpar os dados e gerar estatísticas e gráficos interativos. |
| 4 | **Security Intelligence Platform** | Integrar logs próprios, inventário de serviços, alertas, painel e API quando a base dos projetos anteriores estiver pronta. |

## Referências

- [OWASP Secure Headers Project](https://owasp.org/projects/secure-headers-project)
- [Documentação de TLS do Python](https://docs.python.org/3/library/ssl.html)
- [Considerações de segurança do Flask](https://flask.palletsprojects.com/en/stable/web-security/)
- [Verificação TLS e timeouts no Requests](https://requests.readthedocs.io/en/stable/user/advanced/)
- [Referência de `docker compose up`](https://docs.docker.com/reference/cli/docker/compose/up/)

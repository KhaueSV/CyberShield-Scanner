# CyberShield Scanner · comparação entre verificações

## Objetivo

O painel já registrava verificações de configuração de um serviço. A revisão permite acompanhar o efeito de uma mudança, com um vínculo para a execução anterior e exportação JSON. A execução continua sendo iniciada manualmente para um serviço cadastrado.

## Seleção da referência

Para um registro consultado, o SQLite procura o maior `id` anterior com o mesmo `service_id` e a mesma URL salva no momento da execução. O índice `runs_service_url_id` atende esse acesso e é criado na próxima inicialização. Os registros existentes continuam disponíveis. Se o operador reutilizar um identificador com outro caminho ou porta, o histórico do endereço anterior fica preservado.

## Regras de comparação

| Estado anterior | Estado atual | Resultado |
| --- | --- | --- |
| Revisar | Em ordem | Melhorou |
| Em ordem | Revisar ou Falhou | Piorou |
| Falhou | Revisar ou Em ordem | Melhorou |
| Avaliável | Ignorado ou sem registro | Mudou a disponibilidade da evidência |
| Ignorado ou sem registro | Avaliável | Mudou a disponibilidade da evidência |
| Mesmo estado | Mesmo estado | Sem transição |

Os resultados são alinhados pelo campo `code`, como `csp` e `tls`. Uma checagem que desaparece depois de uma falha TCP fica registrada como mudança na disponibilidade da evidência. Variações de latência ou de descrição com o mesmo estado seguem no relatório de cada execução. A comparação usa os estados registrados pelos critérios disponíveis em cada execução.

## Exportação

`GET /runs/<id>/report.json` retorna um anexo UTF-8. O contrato atual contém `schema` igual a `1`, `audit` com os dados da execução, `baseline` com a referência ou `null` e `changes` com as transições. Cada transição informa `code`, `title`, `kind`, `previous` e `current`. Um estado ausente é representado por `null`.

Os valores de `kind` são `regression`, `recovery` e `evidence_changed`. O JSON é apropriado para comparar registros em scripts. O PDF apresenta as observações e ações sugeridas da execução selecionada.

## Precisão do critério HSTS

Para considerar HSTS em ordem, a verificação exige exatamente uma diretiva `max-age` reconhecível e positiva. Um cabeçalho como `max-age=3600; max-age=0` passa a aparecer como **Revisar**. O critério opera sobre os cabeçalhos da resposta examinada e se aplica a HTTPS. [RFC 6797, definição do cabeçalho HSTS](https://www.rfc-editor.org/rfc/rfc6797.html#section-6.1)

## Exemplo executado

Um servidor temporário serviu o mesmo endereço em duas configurações. Na primeira, a página respondeu com HTTP e sem os quatro cabeçalhos HTML avaliados. Na segunda, passou a enviar CSP, `frame-ancestors`, `nosniff` e uma política de referenciador reconhecida. A contagem baixou de cinco pontos para um e o JSON registrou quatro transições `recovery`.

[Captura da comparação](comparacao.png) · [Exportação JSON da segunda verificação](comparacao-exemplo.json)

## Cobertura automatizada

Os testes exercitam recuperação, regressão, entrada e saída de evidências, primeira execução sem referência e reaproveitamento de um identificador com URL diferente. Também cobrem formatos HSTS válidos, duplicados, combinados, zerados e malformados.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

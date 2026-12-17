# Análise de inteligência: vulnerabilidades do agente de IA Muse, da Meta (2026)

> *Ele é fofo, prestativo e tem a chave de tudo.*

**TLP:CLEAR** (somente fontes públicas) · Analista: **Vitória Lacerda** · 14/12/2026

`MITRE ATT&CK` · `MITRE ATLAS` · `SSVC` · `ICD 203` · `NIST CSF 2.0`

<p align="center">
  <img src="assets/capa.png" alt="Capa: um agente de IA conectado a e-mail, agenda, mensagens, memórias, tokens e arquivos, com um atacante alcançando o agente" width="600">
</p>

## Sumário

1. [Resumo executivo](#1-resumo-executivo)
2. [Avaliação das fontes e metodologia](#2-avaliação-das-fontes-e-metodologia)
3. [Principais achados](#3-principais-achados)
4. [TTPs mapeadas no MITRE ATT&CK e no MITRE ATLAS](#4-ttps-mapeadas-no-mitre-attck-e-no-mitre-atlas)
5. [IOCs e vulnerabilidades](#5-iocs-e-vulnerabilidades)
6. [Relevância para o setor financeiro](#6-relevância-para-o-setor-financeiro)
7. [Avaliações e perspectivas](#7-avaliações-e-perspectivas)
8. [Lacunas, limitações e pontos de discordância](#8-lacunas-limitações-e-pontos-de-discordância)
9. [Recomendações e ações](#9-recomendações-e-ações)
10. [Veredito](#10-veredito)
11. [Referências](#11-referências)

## 1. Resumo executivo

- **Contexto:** lançado em 8/9/2026, o Muse age no e-mail, calendário e mensagens do usuário; cada usuário tem uma VM própria, e o Sentinel controla o que sai para a internet. Em menos de três meses, pesquisadores publicaram um zero-day no app para Mac (21/9) e uma cadeia que ia de uma página web até root na VM do usuário (20/11).
- **Tese central (alta confiança):** duas cadeias públicas e já corrigidas davam controle sobre o agente ou seu ambiente. No Mac, uma configuração não documentada permitia desviar o ditado, injetar instruções e roubar o token da conta. Na nuvem, uma página web maliciosa levava à execução de código, à fuga do container e a root na VM do usuário, com acesso às memórias e ao armazenamento de credenciais.
- **O que os fatos mostram:** nenhuma das três falhas confirmadas (incluindo uma de autenticação achada pelo bug bounty antes do lançamento) exigiu "quebrar" o modelo de IA; todas vieram de engenharia de software comum. Num agente que concentra e-mail, mensagens, arquivos e tokens, uma falha comum herda todos os privilégios dele.
- **Exploração real:** todas as falhas foram corrigidas, e nenhuma fonte relata ataques reais usando essas falhas. Já existe, porém, phishing que usa a marca Muse como isca ([seção 6](#6-relevância-para-o-setor-financeiro)).

## 2. Avaliação das fontes e metodologia

### Requisitos de inteligência (PIRs)

Esta análise responde a três perguntas, definidas antes da coleta (fase de planejamento do ciclo de inteligência):

- **PIR 1:** quais falhas do Muse estão confirmadas, e como cada uma funciona?
- **PIR 2:** alguma delas afeta estações corporativas, e o que um SOC consegue detectar?
- **PIR 3:** que controles reduzem o risco de agentes de IA pessoais em uma instituição financeira?

**Metodologia:** escala do Almirantado e ICD 203 para as fontes e para as estimativas; MITRE ATT&CK, MITRE ATLAS e OWASP Top 10 for Agentic Applications para a análise; SSVC e Pirâmide da Dor para a priorização; NIST CSF 2.0 para as recomendações.

Esta análise usa só informações confirmadas: código público, pesquisa publicada ou declaração do próprio fornecedor. Ficaram de fora relatos com fonte anônima ou baseados em documentos internos não publicados (404 Media, The Information e Reuters), relatos sem confirmação de que os dados eram reais e a disputa entre Amazon e Meta, que não envolve vulnerabilidade.

| Fonte | Nota (A–F / 1–6) | Justificativa |
|---|:---:|---|
| Patrick Wardle (PoC `not-a-mused`) | B1 | Longo histórico em macOS; código público e reproduzível; a Meta confirmou ao corrigir |
| NebuSec (cadeia web → VM) | B2 | Interesse comercial na divulgação; cadeia detalhada e corrigida, sem confirmação pública da Meta nem CVE |
| Meta (Singleton, "Securing Muse") | B2 | Fonte interna e bem informada, mas parte interessada |
| Imprensa e análises secundárias (The Hacker News, InfoQ, SecurityWeek, Gizmodo, iPhone in Canada, The Register, Tecnoblog, Startups, Mundo Conectado; nota de pesquisa da CSA) | B2 | Secundária; usada só no que confere com as fontes primárias |
| Blogs agregadores e resumos gerados por IA | F6 | Excluídos: repetem a imprensa, às vezes com erros |

## 3. Principais achados

| # | Achado | Evidência citada | Confirmado? |
|:---:|---|---|---|
| 1 | No app para Mac, qualquer processo local sem privilégios podia alterar uma configuração não documentada (`endo_voyager_dictation_endpoint`) e desviar o ditado para o atacante, que lia o ditado, injetava instruções executadas pelo Muse e roubava o token da conta | PoC `not-a-mused`; The Hacker News; InfoQ | Sim: código público, e a Meta corrigiu |
| 2 | Hotfix em cerca de um dia, removendo a configuração; a Meta classificou como escalada de privilégio local, não exploração remota | Singleton, via iPhone in Canada; Gizmodo | Sim |
| 3 | O bug bounty pagou cerca de US$ 1,2 milhão por 64 relatos válidos (de mais de 630). O maior prêmio (US$ 300 mil): autenticação que confiava em header de proxy local e expunha conversas e tokens em VMs internas de teste | Meta ("Securing Muse"), via SecurityWeek | Sim: dado do próprio fornecedor |
| 4 | A NebuSec fez o Muse salvar como PDF uma página maliciosa e explorou o Chromium embutido (atrasado em patches e sem sandbox de IPC na exportação): executou código no container, exfiltrou conversas e memórias sem aprovação do Sentinel e, com exploits de kernel, obteve root na VM e acesso às credenciais. Sem fuga para o host nem acesso a outros usuários; tudo corrigido antes da publicação | NebuSec; nota de pesquisa da CSA | Sim, segundo a NebuSec; a Meta não comentou publicamente |
| 5 | Lançamento no Brasil em 3/12/2026, em português, no iOS, Android, muse.ai e WhatsApp, com parceiros locais (Magalu, Shopee, Raia, Drogasil, entre outros). Fontes divergem sobre o app para Mac ([seção 6](#6-relevância-para-o-setor-financeiro)) | Meta Brasil; Tecnoblog; Startups; Mundo Conectado | Sim (anúncio oficial); Mac a confirmar |

## 4. TTPs mapeadas no MITRE ATT&CK e no MITRE ATLAS

O caso usa técnicas clássicas (ATT&CK) e técnicas específicas de IA (ATLAS), separadas nas tabelas abaixo. O mapeamento é meu: nenhuma fonte cita IDs. Só entram técnicas demonstradas no PoC do Wardle ou na pesquisa da NebuSec. IDs conferidos em dez/2026 no site do ATT&CK e na base de dados do ATLAS.

### MITRE ATT&CK

| Técnica (ID) | Como aparece no caso | Fonte de dados para detecção | Cobertura atual |
|---|---|---|---|
| Steal Application Access Token (`T1528`) | Token da conta enviado junto com o ditado ao servidor do atacante | Proxy/DNS: Muse conectando fora da infraestrutura da Meta | A avaliar |
| Drive-by Compromise (`T1189`) + Exploitation for Client Execution (`T1203`) | Usuário pede ao Muse que salve como PDF a página do atacante, que explora o Chromium da exportação | Lado do fornecedor | Fornecedor |
| Exfiltration Over Web Service (`T1567`) | Conversas e memórias saem sem passar pela aprovação do Sentinel | Logs do Sentinel (fornecedor) | Fornecedor |
| Exploitation for Privilege Escalation (`T1068`) / Escape to Host (`T1611`) | Exploits de kernel saem do container e dão root na VM do usuário (aqui, o host do container é a VM do usuário) | Lado do fornecedor | Fornecedor |
| Credentials from Password Stores (`T1555`) | Cadeia da NebuSec: acesso ao armazenamento seguro das credenciais dos conectores, a partir da VM | Fornecedor; no cliente, revisar tokens das contas conectadas | A avaliar |

### MITRE ATLAS

| Técnica (ID) | Como aparece no caso | Fonte de dados para detecção | Cobertura atual |
|---|---|---|---|
| Modify AI Agent Configuration (`AML.T0081`) | Alteração da configuração que define o servidor de ditado | EDR/ESF no macOS: `defaults` ou `plutil` com o bundle ID do Muse, avaliando o processo pai (via `defaults`, quem grava é o `cfprefsd`) | A avaliar |
| LLM Prompt Injection (`AML.T0051`) | Instruções injetadas pelo canal de ditado desviado, que o Muse executa | Logs de atividade do agente (se o fornecedor expuser) | Sem visibilidade |
| AI Agent Tool Invocation (`AML.T0053`) | Agente sequestrado usa as próprias permissões (arquivos, câmera, e-mail, mensagens) | Auditoria das contas conectadas: e-mails enviados, novos logins, uso de OAuth | A avaliar |
| AI Agent Context Poisoning (`AML.T0080`) | Atacante podia alterar memórias e histórico de conversas | Lado do fornecedor | Fornecedor |

No OWASP Top 10 for Agentic Applications (2026), o caso toca ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse), ASI03 (Identity and Privilege Abuse), ASI05 (Unexpected Code Execution) e ASI06 (Memory and Context Poisoning). O princípio comum é o de menor agência: dar ao agente só a autonomia e as permissões que a tarefa exige.

## 5. IOCs e vulnerabilidades

Não há CVE atribuída a nenhuma das falhas, nem IOCs de ataques reais, porque não há exploração conhecida. Os artefatos abaixo servem para hunting e para checar exposição.

| Tipo | Valor | Contexto | Fonte | Escopo |
|---|---|---|---|---|
| Configuração | `endo_voyager_dictation_endpoint` | Preferência local que definia o servidor de ditado; removida no hotfix de 22/9 | Wardle | Muse para Mac anterior a 22/9 |
| Ferramenta | [github.com/pwardle/not-a-mused](https://github.com/pwardle/not-a-mused) | PoC que usa alguns dos mais de 50 comandos que o Muse expõe | Wardle | Mac |
| Componentes | Chromium do exportador de PDF, Sentinel, kernel Linux da VM | Elos da cadeia da NebuSec | NebuSec | Nuvem (corrigido) |

### Priorização com SSVC (CISA)

Sem CVE, não há CVSS, EPSS nem entrada no KEV; o SSVC funciona com pontos de decisão observáveis. A decisão final depende de cada organização (prevalência na missão e impacto no bem-estar público).

| Ponto de decisão | Muse para Mac (Wardle) | Muse na nuvem (NebuSec) |
|---|---|---|
| Exploitation | Public PoC (código no GitHub) | Public PoC (método publicado em detalhe; a definição da CISA inclui) |
| Automatable | Não: exige código local na máquina | Não (não demonstrado): depende de o agente processar a página |
| Technical Impact | Total: o token dá controle do agente | Total: root na VM do usuário |
| Situação | Corrigida em 22/9/2026 (hotfix) | Corrigida antes de 20/11/2026, segundo a NebuSec |

Na cadeia da nuvem, a Meta corrigiu no servidor: não há patch para o cliente aplicar, e o valor está em entender o padrão.

Na Pirâmide da Dor, o nome da configuração é um artefato de baixo nível, que sumiu com o hotfix. Já o comportamento (um processo comum mexendo na configuração do agente, ou o agente falando com um destino inesperado) fica no topo e vale para qualquer agente; por isso as regras das seções [4](#4-ttps-mapeadas-no-mitre-attck-e-no-mitre-atlas) e [9](#9-recomendações-e-ações) se baseiam nele.

## 6. Relevância para o setor financeiro

- **Presença no Brasil:** o Muse está disponível no país desde 3/12/2026, em português e pelo WhatsApp. Funcionários e clientes já podem usá-lo em aparelhos pessoais e corporativos. Não está confirmado se o app para Mac, alvo da falha do Wardle, está disponível aqui: o Tecnoblog o inclui, mas Startups e Mundo Conectado citam só iOS, Android, muse.ai e WhatsApp. Se não estiver, a falha do Mac serve como estudo de caso, e não como exposição direta.
- **Ameaças que se aplicam:** agentes pessoais instalados sem aprovação em estações corporativas e roubo do token que controla o agente.
- **Abuso da marca (fora do escopo principal):** campanhas de phishing já usam o nome Muse. Um falso "Muse Ads" entrou numa operação que imita produtos de IA para roubar credenciais e códigos de MFA de gestores de anúncios, com a técnica Browser-in-the-Browser. Para clientes de bancos brasileiros, golpes com a marca pelo WhatsApp são o risco mais provável no curto prazo, embora ainda não haja campanha documentada no Brasil (hipótese, não fato).
- **O que muda na avaliação de risco:** o agente deve ser tratado como uma identidade privilegiada não humana. As permissões que ele recebe fazem parte da superfície de ataque, e uma falha "só local" vira acesso amplo.

## 7. Avaliações e perspectivas

As avaliações abaixo são minhas e olham para os próximos seis meses (até junho de 2027). A probabilidade segue a escala do ICD 203: quase nenhuma chance (1–5%), muito improvável (5–20%), improvável (20–45%), chances aproximadamente iguais (45–55%), provável (55–80%), muito provável (80–95%) e quase certo (95–99%). A confiança indica a qualidade da base de evidências, e não a probabilidade.

| Avaliação | Probabilidade e confiança | Base e o que mudaria a avaliação |
|---|---|---|
| Novas vulnerabilidades do Muse serão divulgadas até jun/2027 | Muito provável (80–95%). Confiança moderada | Duas cadeias e 64 relatos válidos em poucos meses; bounty ativo (até US$ 300 mil); novos países e conectores ampliam a superfície. Muda se o bounty acabar ou a Meta parar de comentar achados |
| Phishing ou apps falsos com a marca Muse mirando o Brasil serão documentados até jun/2027 | Provável (55–80%). Confiança baixa | Já houve falso Muse Ads em phishing; golpistas exploram lançamentos, e o WhatsApp é central no Brasil. Muda se nada surgir em três meses após o lançamento |
| Exploração real de falha do próprio Muse (não da marca) será documentada até jun/2027 | Improvável (20–45%). Confiança baixa | Falhas corrigidas rápido, risco concentrado no servidor da Meta, e phishing é mais barato. Muda com zero-day explorado ou exploit publicado sem correção |
| ClickFix será usado em campanha real para sequestrar um agente de IA pessoal (qualquer fornecedor) até jun/2027 | Chances aproximadamente iguais (45–55%). Confiança baixa | ClickFix (golpe que convence o usuário a colar e executar um comando) já é comum e o Wardle descreveu o caminho, mas não há demonstração contra agentes. Muda com PoC público ou stealers mirando configurações de agentes |

> [!IMPORTANT]
> Avaliação central: o risco mais provável para o Brasil no curto prazo não está nas falhas técnicas do Muse, e sim na marca dele, usada como isca em golpes. As falhas técnicas continuam importantes porque mostram o que um agente sequestrado consegue fazer.

## 8. Lacunas, limitações e pontos de discordância

- **Transparência baixa do fornecedor:** sem CVE, sem aviso de segurança e sem matriz de versões corrigidas; o cliente não tem como confirmar quais versões estão corrigidas, a não ser pela data de atualização do app.
- **Pesquisa em laboratório:** a cadeia da NebuSec não mostra por quanto tempo a falha esteve exposta, e a Meta não comentou publicamente.
- **Ausência de evidência:** "sem exploração conhecida" não significa que não houve exploração; não existe telemetria pública para confirmar.

### Ponto de discordância: gravidade da falha do Mac

| Posição | O que foi dito ou demonstrado |
|---|---|
| Meta | Escalada de privilégio local: exige código malicioso já rodando na conta do usuário (Singleton) |
| Wardle | Um ClickFix (usuário cola um comando) tornaria o ataque remoto; o token roubado controla o Muse em todos os dispositivos |
| Demonstrado publicamente | O ataque local (PoC `not-a-mused`). O vetor remoto via ClickFix não foi demonstrado |
| Limite técnico | Não lê o cofre de senhas do macOS: o token vai com o ditado redirecionado (The Hacker News) |

## 9. Recomendações e ações

| Tipo | NIST CSF 2.0 | Ação |
|---|---|---|
| Detecção | DE (Detect) | Alertar para `defaults` ou `plutil` com o bundle ID do Muse vindos de processo pai inesperado e para conexões do Muse fora da Meta (ver nota técnica) |
| Threat hunting | ID / DE | Inventariar agentes de IA pessoais nas estações e procurar Muse para Mac anterior a 22/9/2026 |
| Governança | GV (Govern) | Política para agentes pessoais: proibir, ou permitir só com conta separada, sem e-mail corporativo e com permissões mínimas |
| Identidade | PR (Protect) | Tokens do agente são credenciais privilegiadas: revisar apps OAuth no e-mail corporativo e revogar sessões ao remover o agente |
| Playbook de IR | RS (Respond) | Cenário "agente de IA sequestrado": isolar a estação, revogar os tokens, revisar o que o agente fez e avaliar comunicação à ANPD e ao Banco Central |
| Recuperação | RC (Recover) | Reinstalar o agente só a partir de versão corrigida e com permissões revisadas |
| Liderança | GV (Govern) | Briefing executivo sobre o risco de dar a um agente acesso a e-mail e mensagens |

> [!NOTE]
> **Nota técnica sobre a detecção:** com o comando `defaults` (e com a API `CFPreferences`), quem grava a preferência é o `cfprefsd`; já o `plutil` edita o `.plist` direto no disco. Por isso a regra deve olhar a execução de `defaults` ou `plutil` com o bundle ID do Muse e o processo pai dessa execução, e não só o processo que escreve o arquivo. O bundle ID sai de `mdls -name kMDItemCFBundleIdentifier` no `.app`. Um malware que grave direto pela API `CFPreferences`, sem chamar esses binários, escapa da regra; para esse caso, inventariar o valor da preferência via osquery (tabela `preferences`) ou MDM nas versões anteriores a 22/9.

## 10. Veredito

Recomendo como estudo de caso. É um dos exemplos públicos mais claros de 2026 de como falhas comuns viram acesso amplo em um agente de IA; o SOC deve usá-lo para criar uma política de agentes e regras de detecção, não para avaliar o Muse isoladamente.

## 11. Referências

### Fontes primárias

- [Meta Brasil: Muse chega ao Brasil (3/12/2026)](https://about.fb.com/br/news/2026/12/muse-o-agente-pessoal-de-ia-da-meta-chega-ao-brasil/)
- [Patrick Wardle: PoC not-a-mused (GitHub)](https://github.com/pwardle/not-a-mused)
- [Patrick Wardle: perfil no X](https://x.com/patrickwardle)
- [NebuSec: exposição de credenciais no Meta Muse](https://nebusec.ai/research/meta-muse-credential-exposure/)
- [NebuSec: análise técnica da arquitetura do Muse](https://nebusec.ai/research/inside-meta-muse/)

### Imprensa

- [The Hacker News: configuração oculta do Muse](https://thehackernews.com/2026/09/one-hidden-meta-muse-setting-could-let.html)
- [InfoQ: zero-day no Muse e ausência de CVE](https://www.infoq.com/news/2026/09/meta-muse-zeroday/)
- [Gizmodo: hotfix da Meta](https://gizmodo.com/meta-just-patched-a-major-zero-day-vulnerability-in-its-muse-ai-assistant-2000815429)
- [iPhone in Canada: declaração de David Singleton](https://www.iphoneincanada.ca/2026/09/22/muse-mac-app-security-flaw-allows-hackers-to-exploit-the-ai-agent/)
- [Tecnoblog: lançamento do Muse no Brasil](https://tecnoblog.net/noticias/meta-peita-chatgpt-e-libera-agente-24x7-de-graca-no-brasil/)
- [Startups: Muse chega ao Brasil (plataformas disponíveis)](https://startups.com.br/dados-e-agentes/muse-da-meta-chega-ao-brasil-apos-estreia-recorde-nos-eua/)
- [Mundo Conectado: Muse no Brasil (plataformas disponíveis)](https://www.mundoconectado.com.br/inteligencia-artificial/meta-lanca-muse-seu-agente-pessoal-de-ia-no-brasil/)
- [CSA: nota de pesquisa sobre a cadeia da NebuSec](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/11/CSA_research_note_meta_muse_sentinel_bypass_agent_egress_20261121-csa-styled.pdf)
- [The Register: phishing com falso Muse Ads](https://www.theregister.com/research/2026/10/07/browser-in-browser-attacks-use-fake-meta-muse-ad-lure-to-steal-credentials/5301505)
- [SecurityWeek: resultados do bug bounty do Muse](https://www.securityweek.com/meta-shares-top-muse-bug-bounty-findings-as-payouts-reach-1-2-million/amp/)

### Frameworks

- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [CISA: Stakeholder-Specific Vulnerability Categorization (SSVC)](https://www.cisa.gov/ssvc)
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)

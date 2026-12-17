# Portfólio de CTI | Vitoria Lacerda

Análises de inteligência de ameaças cibernéticas com fontes abertas, do relatório à detecção.

## Caso em destaque: CNA Financial e o Phoenix Locker

Em 2021, uma falsa atualização de navegador levou a 16 dias de intrusão e a um ataque de ransomware contra a seguradora CNA. O relatório responde quem provavelmente atacou, como, e o que cada equipe de uma empresa deveria fazer para barrar um ataque parecido.

| Entrega | O que mostra |
|---|---|
| [Relatório completo](relatorios/2026-11-cna-phoenix-locker.md) | 33 fontes avaliadas pelo Admiralty Code, atribuição com ACH e Diamond Model, lacunas, vieses e cenários |
| [Layer ATT&CK](attack-layers/cna-phoenix-locker.json) | 16 técnicas, separando o que foi observado no ataque do que é conhecido do grupo |
| [Regras Sigma](deteccoes/sigma/) | 5 regras, da entrada ao impacto |
| [Hunt em KQL](hunting/2026-11-cna-phoenix-locker.md) | 6 consultas para o Microsoft Defender XDR |
| [IOCs](iocs/2026-11-cna-phoenix-locker.csv) | 31 indicadores neutralizados, com fonte, confiança e validade |

**Conclusão principal:** a autoria provável é do Evil Corp, com confiança moderada. O nome do ransomware muda, mas a porta de entrada se repete, por isso a detecção se apoia em comportamento.

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `relatorios/` | Relatórios de inteligência |
| `attack-layers/` | Layers para o [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (Open Existing Layer → Upload from local) |
| `deteccoes/sigma/` | Regras Sigma |
| `hunting/` | Hipóteses e consultas de hunting |
| `iocs/` | Indicadores em CSV |
| `templates/` | Modelos de relatório, perfil de ator e avaliação de fontes |
| `tools/` | `ioc-tool.ps1`: neutraliza, restaura e extrai IOCs |

## Avisos

- Só fontes públicas. Este repositório não contém amostras de malware.
- As regras Sigma são experimentais e as consultas não foram testadas em produção. Valide no seu ambiente antes de usar.
- Os IOCs de rede são de 2021: use para busca retroativa, não para bloqueio.


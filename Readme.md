# EscalaMind BR

Analisador inteligente de **escalação de privilégio**  lê a saída do
**linPEAS** (Linux) ou **winPEAS** (Windows) e prioriza os vetores mais
prováveis, explicando o *porquê* de cada achado e sugerindo o próximo
passo de investigação. Não executa nada no alvo e não gera exploits
prontos  é uma camada de triagem sobre um output que você já coletou.


## ⚠️ Aviso legal

Use **somente** em máquinas/laboratórios que você possui ou administra
(CTF, HackTheBox, TryHackMe) ou com **autorização explícita e por
escrito** do responsável pelo sistema. Uso não autorizado pode se
enquadrar na **Lei 12.737/2012** e, se dados pessoais forem expostos,
na **LGPD (Lei 13.709/2018)**. O autor não se responsabiliza por uso
indevido.

## Instalação

```bash
pip install requests colorama --break-system-packages
```

(`colorama` e `requests` são opcionais — sem eles a ferramenta ainda
roda, só perde a cor no terminal e a camada de IA.)

## Uso rápido — modo demonstração (sem precisar rodar nada real)

```bash
python3 escalamind_br.py --demo linux -v
python3 escalamind_br.py --demo windows -v
```

## Uso com dados reais

```bash
# a partir de um arquivo salvo (ex: ./linpeas.sh > saida.txt)
python3 escalamind_br.py --input saida.txt -v --output relatorio.md

# direto via pipe
cat saida_linpeas.txt | python3 escalamind_br.py --stdin -v
```

A ferramenta detecta automaticamente se o conteúdo é de Linux ou
Windows (`--os auto`, padrão). Force com `--os linux` ou `--os windows`
se precisar.

## Camada opcional de IA (síntese executiva)

Sem nenhuma API configurada, a ferramenta já funciona 100% com o motor
de regras. Se quiser uma síntese em linguagem natural priorizando por
onde começar, ative a camada de IA com qualquer endpoint compatível
com a API de chat da OpenAI:

```bash
export ESCALAMIND_API_KEY="sua_chave_aqui"
python3 escalamind_br.py --input saida.txt --use-ai \
    --url https://api.seuservico.com/v1/chat/completions \
    --model nome-do-modelo
```

**Nunca passe a API key direto na linha de comando** — ela é lida de
uma variável de ambiente (`ESCALAMIND_API_KEY` por padrão, ou defina
outro nome com `--api-key-env`).

## O que a base de regras cobre

**Linux (18 regras):** binários SUID/SGID conhecidos no GTFOBins,
SUID não catalogado, `sudo -l` com NOPASSWD (genérico e apontando pra
binário do GTFOBins), `/etc/passwd` e `/etc/shadow` graváveis/legíveis,
grupos privilegiados (docker, lxd/lxc), cron jobs graváveis ou com
caminho relativo, capabilities perigosas (`cap_setuid`, `cap_sys_admin`,
`cap_dac_override`), NFS com `no_root_squash`, arquivos de serviço
systemd graváveis, diretório gravável no PATH, versão de kernel,
credenciais em texto claro, senhas no `.bash_history`, scripts SUID
esquecidos em `/opt` ou `/srv`.

**Windows (10 regras):** unquoted service path, `AlwaysInstallElevated`,
permissões fracas em binário/registro de serviço, credenciais de
AutoLogon, tarefa agendada gravável, `SeImpersonatePrivilege` (família
"Potato"), `SeDebugPrivilege`, senha em Group Policy Preferences
(`cpassword`), arquivos `unattend.xml`/`sysprep`, permissão fraca em
pastas de Program Files.

Cada achado tem: severidade (CRÍTICA/ALTA/MÉDIA/BAIXA/INFO), categoria,
explicação do porquê é explorável, próximo passo sugerido e, quando
aplicável, a referência pública relacionada (GTFOBins etc.).

## Opções

| Flag | Descrição |
|---|---|
| `--input` | Arquivo com a saída do linPEAS/winPEAS |
| `--stdin` | Lê do pipe/entrada padrão |
| `--demo {linux,windows}` | Roda com dados de demonstração embutidos |
| `--os {auto,linux,windows}` | Força o sistema de origem (default: automático) |
| `--output` | Caminho do relatório em Markdown |
| `-v / --verbose` | Mostra a linha capturada e a explicação completa |
| `--top N` | Mostra apenas os N achados de maior severidade |
| `--use-ai` | Ativa a síntese executiva via LLM |
| `--url` | Endpoint de chat compatível com API OpenAI (para `--use-ai`) |
| `--model` | Nome do modelo (default: `gpt-3.5-turbo`) |
| `--api-key-env` | Variável de ambiente com a API key (default: `ESCALAMIND_API_KEY`) |
| `--sim-confirmacao` | Pula a confirmação interativa (scripts/CI) |

## Como funciona por dentro

1. Remove códigos de cor ANSI (a saída real do linPEAS vem colorida)
2. Detecta o sistema (Linux/Windows) por palavras-chave características
3. Roda cada linha contra a base de regras (regex + severidade)
4. Deduplica achados idênticos e resolve sobreposições (ex: um SUID
   conhecido no GTFOBins não aparece também como "não catalogado")
5. Ordena por severidade
6. Opcionalmente, envia os achados principais pra uma IA gerar uma
   síntese executiva em português
7. Imprime no terminal (colorido) e, se pedido, exporta um relatório
   completo em Markdown

## Roadmap (ideias pra próxima versão)

- Suporte a saída do PEASS-ng em formato JSON (mais estruturado que texto)
- Base de regras editável via arquivo YAML externo
- Modo "watch" para reanalizar automaticamente quando o arquivo mudar
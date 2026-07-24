#!/usr/bin/env python3
# -*- coding: utf-8 -*-


import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import List, Optional, Dict

try:
    import requests
except ImportError:
    requests = None  # a camada de IA fica indisponivel, mas o motor de regras funciona normalmente

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
except ImportError:
    class _NoColor:
        def __getattr__(self, _):
            return ""
    Fore = Style = _NoColor()  # type: ignore


# ============================================================================
# BANNER E AVISO LEGAL
# ============================================================================

BANNER = rf"""{Fore.GREEN}
 _____              _       __  __ _           _   ____  _____
| ____|___  ___ __ _| | __ _|  \/  (_)_ __   __| | | __ )|  _  |
|  _| / __|/ __/ _` | |/ _` | |\/| | | '_ \ / _` | |  _ \| |_) |
| |___\__ \ (_| (_| | | (_| | |  | | | | | | (_| | | |_) |  _ <
|_____|___/\___\__,_|_|\__,_|_|  |_|_|_| |_|\__,_| |____/|_| \_\
{Style.RESET_ALL}{Fore.CYAN}Priorizador de Escalação de Privilégio  |  linPEAS / winPEAS  |  Cybersegurança na Prática{Style.RESET_ALL}
"""

DISCLAIMER = f"""{Fore.YELLOW}
============================================================================
 AVISO LEGAL - LEIA ANTES DE CONTINUAR
============================================================================
 Esta ferramenta analisa a SAIDA de scripts de enumeracao (linPEAS/winPEAS)
 para apontar possiveis vetores de escalacao de privilegio. Ela NAO explora
 nada sozinha e NAO executa comandos no alvo — apenas interpreta um texto
 que voce ja coletou.

 Use SOMENTE em:
   - Maquinas e laboratorios que voce possui ou administra (CTF, HTB, THM); OU
   - Sistemas com AUTORIZACAO EXPLICITA E POR ESCRITO do responsavel.

 O uso das informacoes aqui geradas contra sistemas de terceiros sem
 autorizacao pode se enquadrar na Lei 12.737/2012 (Lei Carolina Dieckmann).
 Caso dados pessoais sejam expostos no processo, a LGPD (Lei 13.709/2018)
 tambem pode se aplicar.

 O autor desta ferramenta nao se responsabiliza por uso indevido.
============================================================================
{Style.RESET_ALL}"""


def exigir_confirmacao(pular: bool = False) -> None:
    print(BANNER)
    print(DISCLAIMER)
    if pular: 
        return
    resposta = input(
        f"{Fore.YELLOW}Digite 'CONFIRMO' para declarar que voce tem autorizacao "
        f"para analisar este material: {Style.RESET_ALL}"
    ).strip().upper()
    if resposta != "CONFIRMO":
        print(f"{Fore.RED}Confirmacao nao recebida. Encerrando.{Style.RESET_ALL}")
        sys.exit(1)
    print()


# ============================================================================
# SEVERIDADE
# ============================================================================

class Severidade(IntEnum):
    INFO = 0
    BAIXA = 1
    MEDIA = 2
    ALTA = 3
    CRITICA = 4

    @property
    def rotulo(self) -> str:
        return {
            Severidade.INFO: "INFO",
            Severidade.BAIXA: "BAIXA",
            Severidade.MEDIA: "MEDIA",
            Severidade.ALTA: "ALTA",
            Severidade.CRITICA: "CRITICA",
        }[self]

    @property
    def cor(self) -> str:
        return {
            Severidade.INFO: Fore.CYAN,
            Severidade.BAIXA: Fore.WHITE,
            Severidade.MEDIA: Fore.YELLOW,
            Severidade.ALTA: Fore.RED,
            Severidade.CRITICA: Fore.RED + Style.BRIGHT,
        }[self]


# ============================================================================
# BASE DE REGRAS
# ============================================================================

@dataclass
class Regra:
    id: str
    sistema: str          # "linux" | "windows" | "ambos"
    categoria: str
    severidade: Severidade
    titulo: str
    padrao: re.Pattern
    explicacao: str
    proximo_passo: str
    referencia: str = ""   # base publica relacionada (GTFOBins, HackTricks, etc.)


# Lista curta e nao-exaustiva de binarios classicamente perigosos em SUID,
# documentados publicamente no projeto GTFOBins.
_GTFOBINS_SUID = (
    r"find|nmap|vim|vi|python[0-9.]*|perl|awk|gawk|less|more|cp|bash|sh|"
    r"node|php|ruby|gdb|tar|zip|env|nice|ftp|man|nano|emacs|xxd|scp|rsync|"
    r"docker|systemctl|apt|apt-get|dpkg"
)


def _p(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


REGRAS_LINUX: List[Regra] = [
    Regra(
        id="LIN-001",
        sistema="linux",
        categoria="SUID/SGID",
        severidade=Severidade.CRITICA,
        titulo="Binário SUID conhecido no GTFOBins",
        padrao=_p(rf"(?:-rws\S*|suid).*/(?:{_GTFOBINS_SUID})\s*$"),
        explicacao=(
            "O binário está com o bit SUID ativo e consta no GTFOBins como "
            "explorável para escalar privilégio quando executado como root."
        ),
        proximo_passo="Consulte a entrada do binário no GTFOBins e confirme o vetor manualmente antes de agir.",
        referencia="GTFOBins",
    ),
    Regra(
        id="LIN-002",
        sistema="linux",
        categoria="SUID/SGID",
        severidade=Severidade.MEDIA,
        titulo="Binário SUID não catalogado",
        padrao=_p(r"-rwsr-[xs]r-[xt]\s+\d+\s+root\s+root"),
        explicacao="Binário com SUID pertencente ao root que não está na lista de binários conhecidos — pode ser um script/binário customizado vulnerável.",
        proximo_passo="Verifique manualmente o que o binário faz e se aceita entrada controlável pelo usuário.",
    ),
    Regra(
        id="LIN-003",
        sistema="linux",
        categoria="Sudo",
        severidade=Severidade.CRITICA,
        titulo="NOPASSWD: ALL no sudoers",
        padrao=_p(r"NOPASSWD:\s*ALL"),
        explicacao="O usuário pode rodar qualquer comando como root via sudo sem digitar senha — escalada trivial.",
        proximo_passo="Rode 'sudo -l' para confirmar e use 'sudo su' ou 'sudo bash' para virar root.",
    ),
    Regra(
        id="LIN-004",
        sistema="linux",
        categoria="Sudo",
        severidade=Severidade.CRITICA,
        titulo="Regra de sudo aponta para binário do GTFOBins",
        padrao=_p(rf"NOPASSWD.*(?:{_GTFOBINS_SUID})"),
        explicacao="A regra de sudo libera um binário que o GTFOBins documenta como capaz de gerar um shell ou ler/escrever arquivos como root.",
        proximo_passo="Confirme a entrada específica do binário liberado no GTFOBins (seção 'Sudo').",
        referencia="GTFOBins",
    ),
    Regra(
        id="LIN-005",
        sistema="linux",
        categoria="Permissões de Arquivo",
        severidade=Severidade.CRITICA,
        titulo="/etc/passwd gravável",
        padrao=_p(r"/etc/passwd.*(?:writable|w-rw-rw|is writable)"),
        explicacao="Se /etc/passwd pode ser editado, é possível adicionar um usuário com UID 0 (root) diretamente.",
        proximo_passo="Confirme a permissão com 'ls -l /etc/passwd' antes de qualquer edição.",
    ),
    Regra(
        id="LIN-006",
        sistema="linux",
        categoria="Permissões de Arquivo",
        severidade=Severidade.CRITICA,
        titulo="/etc/shadow gravável ou legível",
        padrao=_p(r"/etc/shadow.*(?:writable|readable|is writable|is readable)"),
        explicacao="Acesso ao /etc/shadow expõe hashes de senha (leitura) ou permite alterar senha de qualquer usuário, incluindo root (escrita).",
        proximo_passo="Se legível, tente quebrar os hashes offline. Se gravável, avalie sobrescrever o hash do root com um conhecido.",
    ),
    Regra(
        id="LIN-007",
        sistema="linux",
        categoria="Grupos Privilegiados",
        severidade=Severidade.ALTA,
        titulo="Usuário no grupo docker",
        padrao=_p(r"\bdocker\b.*groups|groups.*\bdocker\b"),
        explicacao="Membros do grupo docker podem montar o filesystem do host dentro de um container e obter root efetivo.",
        proximo_passo="Confirme com 'id' e, se autorizado, monte '/' dentro de um container privilegiado para validar.",
    ),
    Regra(
        id="LIN-008",
        sistema="linux",
        categoria="Grupos Privilegiados",
        severidade=Severidade.ALTA,
        titulo="Usuário no grupo lxd/lxc",
        padrao=_p(r"\blxd\b.*groups|groups.*\blxd\b|\blxc\b.*groups"),
        explicacao="O grupo lxd permite criar containers privilegiados que montam o disco do host, resultando em root.",
        proximo_passo="Verifique se há imagens LXD disponíveis e teste a criação de um container montando o host.",
    ),
    Regra(
        id="LIN-009",
        sistema="linux",
        categoria="Cron",
        severidade=Severidade.ALTA,
        titulo="Script de cron gravável pelo usuário atual",
        padrao=_p(r"cron.*(?:writable|is writable).*\.sh|\.sh.*(?:writable|is writable).*cron"),
        explicacao="Se o script chamado pelo cron é gravável e roda como root, editar o conteúdo garante execução como root no próximo disparo.",
        proximo_passo="Confirme o horário do cron job e a permissão de escrita antes de modificar o script.",
    ),
    Regra(
        id="LIN-010",
        sistema="linux",
        categoria="Cron",
        severidade=Severidade.MEDIA,
        titulo="Cron job referenciando script com caminho relativo",
        padrao=_p(r"cron.*(?:PATH=.*:\.|(?<!/)\b\w+\.sh\b(?!/))"),
        explicacao="Scripts chamados sem caminho absoluto podem ser sequestrados via manipulação do PATH ou de diretórios graváveis anteriores no PATH.",
        proximo_passo="Verifique o PATH efetivo do cron e se algum diretório antes do esperado é gravável.",
    ),
    Regra(
        id="LIN-011",
        sistema="linux",
        categoria="Capabilities",
        severidade=Severidade.ALTA,
        titulo="Capability perigosa detectada (cap_setuid/cap_sys_admin/cap_dac_override)",
        padrao=_p(r"cap_(setuid|sys_admin|dac_override|dac_read_search)\S*\s*\+ep"),
        explicacao="A capability concedida ao binário permite operações equivalentes a privilégios de root (trocar UID, montar filesystems ou ignorar checagem de permissões).",
        proximo_passo="Identifique o binário e verifique no GTFOBins (seção Capabilities) se há um vetor documentado.",
        referencia="GTFOBins",
    ),
    Regra(
        id="LIN-012",
        sistema="linux",
        categoria="NFS",
        severidade=Severidade.ALTA,
        titulo="Export NFS com no_root_squash",
        padrao=_p(r"no_root_squash"),
        explicacao="Permite que um cliente NFS monte o compartilhamento mantendo privilégios de root, possibilitando criar um binário SUID a partir de outra máquina.",
        proximo_passo="Monte o export a partir de uma máquina onde você tenha root e crie um binário SUID root ali.",
    ),
    Regra(
        id="LIN-013",
        sistema="linux",
        categoria="Serviços",
        severidade=Severidade.ALTA,
        titulo="Arquivo de serviço systemd gravável",
        padrao=_p(r"\.service.*(?:writable|is writable)"),
        explicacao="Editar a unit do systemd permite trocar o comando executado quando o serviço (frequentemente root) for reiniciado.",
        proximo_passo="Verifique se o serviço pode ser reiniciado pelo usuário atual ou se reinicia automaticamente.",
    ),
    Regra(
        id="LIN-014",
        sistema="linux",
        categoria="PATH",
        severidade=Severidade.MEDIA,
        titulo="Diretório gravável presente no PATH",
        padrao=_p(r"PATH=.*(?:/tmp|/home/[^:]+|/dev/shm)"),
        explicacao="Um diretório gravável dentro do PATH antes dos diretórios do sistema permite sequestrar chamadas a binários sem caminho absoluto.",
        proximo_passo="Confirme a ordem do PATH e teste criar um binário com o nome de um comando comumente chamado por root.",
    ),
    Regra(
        id="LIN-015",
        sistema="linux",
        categoria="Kernel",
        severidade=Severidade.BAIXA,
        titulo="Versão de kernel identificada",
        padrao=_p(r"Linux version \d+\.\d+|Kernel version:?\s*\d+\.\d+"),
        explicacao="Uma versão de kernel específica foi identificada — pode haver CVEs de escalação de privilégio conhecidos para ela.",
        proximo_passo="Cruze a versão com bases públicas de CVE (não execute exploits não verificados em ambientes de produção).",
    ),
    Regra(
        id="LIN-016",
        sistema="linux",
        categoria="Credenciais",
        severidade=Severidade.ALTA,
        titulo="Possível credencial em texto claro",
        padrao=_p(r"(?<!no)(?:password|passwd|senha|api[_-]?key|secret)\s*[:=]\s*\S+"),
        explicacao="Foi encontrado um padrão que se parece com uma credencial em texto claro em um arquivo de configuração ou variável de ambiente.",
        proximo_passo="Confirme manualmente o contexto do arquivo e teste a credencial em outros serviços (reuso de senha é comum).",
    ),
    Regra(
        id="LIN-017",
        sistema="linux",
        categoria="Credenciais",
        severidade=Severidade.MEDIA,
        titulo="Comando com senha no histórico do shell",
        padrao=_p(r"\.bash_history.*(?:-p\S+|password|mysql -u)"),
        explicacao="Comandos salvos no histórico podem conter senhas passadas por parâmetro, reveladas em texto claro.",
        proximo_passo="Revise o .bash_history completo em busca de credenciais reutilizáveis.",
    ),
    Regra(
        id="LIN-018",
        sistema="linux",
        categoria="Permissões de Arquivo",
        severidade=Severidade.MEDIA,
        titulo="Diretório /opt ou /srv com script SUID/root gravável",
        padrao=_p(r"/(?:opt|srv)/\S+\.sh.*(?:writable|suid|root)"),
        explicacao="Scripts fora dos diretórios padrão, executados com privilégio elevado e com permissão de escrita, são um vetor comum e frequentemente esquecido.",
        proximo_passo="Leia o conteúdo do script e verifique quem/o que o invoca antes de editar.",
    ),
]

REGRAS_WINDOWS: List[Regra] = [
    Regra(
        id="WIN-001",
        sistema="windows",
        categoria="Serviços",
        severidade=Severidade.ALTA,
        titulo="Unquoted Service Path",
        padrao=_p(r"unquoted.*service.*path|service path.*unquoted"),
        explicacao="Um caminho de serviço sem aspas e com espaços permite que o Windows tente executar um binário colocado em um diretório intermediário do caminho, caso seja gravável.",
        proximo_passo="Verifique se algum diretório intermediário do caminho é gravável pelo usuário atual.",
    ),
    Regra(
        id="WIN-002",
        sistema="windows",
        categoria="Políticas",
        severidade=Severidade.CRITICA,
        titulo="AlwaysInstallElevated habilitado",
        padrao=_p(r"AlwaysInstallElevated"),
        explicacao="Com essa policy ativa (HKLM e HKCU), qualquer pacote .msi é instalado com privilégios de SYSTEM, independente do usuário.",
        proximo_passo="Gere um instalador MSI malicioso de teste e instale-o para validar a elevação (apenas em ambiente autorizado).",
    ),
    Regra(
        id="WIN-003",
        sistema="windows",
        categoria="Serviços",
        severidade=Severidade.ALTA,
        titulo="Permissão fraca em binário ou registro de serviço",
        padrao=_p(r"(?:service|binpath).*(?:writable|weak permission|full control)"),
        explicacao="Se o executável do serviço ou sua chave de registro pode ser sobrescrito, o próximo start do serviço executa o que for colocado ali — geralmente como SYSTEM.",
        proximo_passo="Confirme com icacls/accesschk quem tem permissão de escrita antes de substituir o binário.",
    ),
    Regra(
        id="WIN-004",
        sistema="windows",
        categoria="Credenciais",
        severidade=Severidade.ALTA,
        titulo="Credenciais de AutoLogon no registro",
        padrao=_p(r"DefaultPassword|AutoAdminLogon"),
        explicacao="Credenciais de logon automático ficam armazenadas em texto claro no registro e podem pertencer a uma conta com mais privilégios.",
        proximo_passo="Leia a chave de registro Winlogon completa para confirmar usuário e senha.",
    ),
    Regra(
        id="WIN-005",
        sistema="windows",
        categoria="Agendamento",
        severidade=Severidade.ALTA,
        titulo="Tarefa agendada aponta para arquivo gravável",
        padrao=_p(r"scheduled task.*(?:writable|is writable)"),
        explicacao="Se o binário/script executado pela tarefa agendada é gravável e roda com privilégio elevado, editar o arquivo garante execução com esse privilégio.",
        proximo_passo="Verifique o usuário configurado para rodar a tarefa e a periodicidade de execução.",
    ),
    Regra(
        id="WIN-006",
        sistema="windows",
        categoria="Privilégios de Token",
        severidade=Severidade.CRITICA,
        titulo="Privilégio SeImpersonatePrivilege habilitado",
        padrao=_p(r"SeImpersonatePrivilege"),
        explicacao="Esse privilégio está associado à família de exploits conhecida como 'Potato' (JuicyPotato, PrintSpoofer, RoguePotato), que abusa de impersonation de tokens de serviços do sistema.",
        proximo_passo="Pesquise a família 'Potato' compatível com a versão do Windows identificada antes de prosseguir.",
        referencia="Categoria de exploits públicos 'Potato'",
    ),
    Regra(
        id="WIN-007",
        sistema="windows",
        categoria="Privilégios de Token",
        severidade=Severidade.ALTA,
        titulo="Privilégio SeDebugPrivilege habilitado",
        padrao=_p(r"SeDebugPrivilege"),
        explicacao="Permite abrir handles de processos de outros usuários, incluindo SYSTEM, possibilitando injeção ou dump de memória para extrair credenciais.",
        proximo_passo="Avalie ferramentas de dump de processo autorizadas para o ambiente do laboratório.",
    ),
    Regra(
        id="WIN-008",
        sistema="windows",
        categoria="Credenciais",
        severidade=Severidade.CRITICA,
        titulo="Senha armazenada em Group Policy Preferences (cpassword)",
        padrao=_p(r"cpassword"),
        explicacao="O atributo cpassword em arquivos de GPP é cifrado com uma chave AES publicamente conhecida da Microsoft, tornando a senha trivialmente reversível.",
        proximo_passo="Extraia e decifre o valor cpassword usando a chave pública documentada da Microsoft.",
    ),
    Regra(
        id="WIN-009",
        sistema="windows",
        categoria="Arquivos de Instalação",
        severidade=Severidade.ALTA,
        titulo="Arquivo unattend.xml / sysprep encontrado",
        padrao=_p(r"unattend\.xml|sysprep\.(?:xml|inf)"),
        explicacao="Arquivos de instalação automatizada frequentemente contêm senhas de administrador local em Base64.",
        proximo_passo="Localize e decodifique o campo de senha em Base64 dentro do arquivo.",
    ),
    Regra(
        id="WIN-010",
        sistema="windows",
        categoria="Permissões de Pasta",
        severidade=Severidade.MEDIA,
        titulo="Permissão de escrita em pasta de Program Files",
        padrao=_p(r"program files.*(?:writable|full control|weak permission)"),
        explicacao="Se um usuário sem privilégio pode escrever em uma pasta de aplicação executada por um usuário elevado, é possível substituir DLLs ou binários.",
        proximo_passo="Identifique quem executa o binário instalado nessa pasta e quando.",
    ),
]

TODAS_AS_REGRAS: List[Regra] = REGRAS_LINUX + REGRAS_WINDOWS


# ============================================================================
# LEITURA E PRE-PROCESSAMENTO
# ============================================================================

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def limpar_ansi(texto: str) -> str:
    """Remove códigos de cor ANSI comuns na saída real do linPEAS/winPEAS."""
    return _ANSI_RE.sub("", texto)


def detectar_sistema(texto: str) -> str:
    t = texto.lower()
    if "winpeas" in t or "seimpersonate" in t or "unquoted" in t:
        return "windows"
    if "linpeas" in t or "peass" in t or "/etc/passwd" in t or "suid" in t:
        return "linux"
    return "linux"  # default razoável


# ============================================================================
# MOTOR DE ANALISE
# ============================================================================

@dataclass
class Achado:
    regra: Regra
    linha: str
    numero_linha: int


def analisar(texto: str, sistema: str) -> List[Achado]:
    texto_limpo = limpar_ansi(texto)
    linhas = texto_limpo.splitlines()

    if sistema == "linux":
        regras = REGRAS_LINUX
    elif sistema == "windows":
        regras = REGRAS_WINDOWS
    else:
        regras = TODAS_AS_REGRAS

    achados: List[Achado] = []
    vistos = set()  # (regra.id, linha) para deduplicar

    for i, linha in enumerate(linhas, start=1):
        linha_stripped = linha.strip()
        if not linha_stripped:
            continue
        for regra in regras:
            if regra.padrao.search(linha_stripped):
                chave = (regra.id, linha_stripped)
                if chave in vistos:
                    continue
                vistos.add(chave)
                achados.append(Achado(regra=regra, linha=linha_stripped, numero_linha=i))

    achados.sort(key=lambda a: (-a.regra.severidade.value, a.regra.id))

    # Evita redundância: se um binário SUID já foi identificado como conhecido (LIN-001),
    # não repete o mesmo achado como "não catalogado" (LIN-002).
    linhas_conhecidas = {a.linha for a in achados if a.regra.id == "LIN-001"}
    achados = [a for a in achados if not (a.regra.id == "LIN-002" and a.linha in linhas_conhecidas)]

    return achados


# ============================================================================
# CAMADA OPCIONAL DE IA (sintese executiva)
# ============================================================================

def sintese_com_ia(achados: List[Achado], url: str, api_key: Optional[str], model: str, top_n: int = 5) -> Optional[str]:
    if requests is None:
        print(f"{Fore.YELLOW}[Aviso] Biblioteca 'requests' não instalada — pulando a camada de IA.{Style.RESET_ALL}")
        return None

    principais = achados[:top_n]
    if not principais:
        return None

    resumo_achados = "\n".join(
        f"- [{a.regra.severidade.rotulo}] {a.regra.titulo} (categoria: {a.regra.categoria}) "
        f"— linha capturada: \"{a.linha[:160]}\""
        for a in principais
    )

    prompt = (
        "Você é um instrutor de pentest explicando achados de escalação de privilégio "
        "para um aluno de nível intermediário, em português do Brasil. "
        "Com base na lista de achados abaixo (já classificados por severidade), escreva um "
        "parágrafo curto (até 120 palavras) recomendando por qual vetor começar e por quê, "
        "de forma direta e sem repetir literalmente os achados um por um.\n\n"
        f"Achados:\n{resumo_achados}"
    )

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.4,
        "max_tokens": 300,
    }

    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=30)
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"].strip()
    except Exception as e:
        print(f"{Fore.YELLOW}[Aviso] Falha ao consultar a IA ({e}). Seguindo apenas com o motor de regras.{Style.RESET_ALL}")
        return None


# ============================================================================
# SAIDA / RELATORIO
# ============================================================================

def imprimir_achados(achados: List[Achado], verboso: bool) -> None:
    if not achados:
        print(f"{Fore.YELLOW}Nenhum padrão conhecido foi encontrado no texto analisado.{Style.RESET_ALL}")
        print("Isso não significa que o alvo está livre de vetores — apenas que nenhum dos padrões "
              "desta base de regras deu match. Revise manualmente.\n")
        return

    contagem: Dict[str, int] = {}
    for a in achados:
        contagem[a.regra.severidade.rotulo] = contagem.get(a.regra.severidade.rotulo, 0) + 1

    print(f"{Fore.CYAN}Total de achados: {len(achados)}{Style.RESET_ALL}")
    for rotulo in ["CRITICA", "ALTA", "MEDIA", "BAIXA", "INFO"]:
        if rotulo in contagem:
            cor = next(s.cor for s in Severidade if s.rotulo == rotulo)
            print(f"  {cor}{rotulo}: {contagem[rotulo]}{Style.RESET_ALL}")
    print()

    for idx, a in enumerate(achados, start=1):
        cor = a.regra.severidade.cor
        print(f"{cor}[{a.regra.severidade.rotulo:>8}]{Style.RESET_ALL} "
              f"{Fore.CYAN}{a.regra.id}{Style.RESET_ALL} — {a.regra.titulo}")
        print(f"   Categoria: {a.regra.categoria}" + (f"  |  Ref: {a.regra.referencia}" if a.regra.referencia else ""))
        if verboso:
            linha_exibida = a.linha if len(a.linha) <= 150 else a.linha[:150] + "..."
            print(f"   Linha ({a.numero_linha}): {Style.DIM}{linha_exibida}{Style.RESET_ALL}")
            print(f"   Por quê: {a.regra.explicacao}")
        print(f"   Próximo passo: {a.regra.proximo_passo}")
        print()


def gerar_relatorio_md(achados: List[Achado], caminho: str, sistema: str, sintese_ia: Optional[str]) -> None:
    linhas = []
    linhas.append("# Relatório EscalaMind BR\n")
    linhas.append(f"- **Sistema analisado:** {sistema}")
    linhas.append(f"- **Data:** {datetime.now().strftime('%d/%m/%Y %H:%M')}")
    linhas.append(f"- **Total de achados:** {len(achados)}\n")

    if sintese_ia:
        linhas.append("## Síntese da IA\n")
        linhas.append(sintese_ia + "\n")

    linhas.append("## Achados priorizados\n")
    linhas.append("| Severidade | ID | Categoria | Título | Linha (nº) |")
    linhas.append("|---|---|---|---|---|")
    for a in achados:
        linhas.append(f"| {a.regra.severidade.rotulo} | {a.regra.id} | {a.regra.categoria} | {a.regra.titulo} | {a.numero_linha} |")

    linhas.append("\n## Detalhes\n")
    for a in achados:
        linhas.append(f"### {a.regra.id} — {a.regra.titulo} ({a.regra.severidade.rotulo})")
        linhas.append(f"- **Categoria:** {a.regra.categoria}")
        if a.regra.referencia:
            linhas.append(f"- **Referência:** {a.regra.referencia}")
        linhas.append(f"- **Linha capturada ({a.numero_linha}):** `{a.linha}`")
        linhas.append(f"- **Por quê:** {a.regra.explicacao}")
        linhas.append(f"- **Próximo passo:** {a.regra.proximo_passo}\n")

    with open(caminho, "w", encoding="utf-8") as f:
        f.write("\n".join(linhas))
    print(f"{Fore.CYAN}Relatório salvo em:{Style.RESET_ALL} {caminho}")


# ============================================================================
# DADOS DE DEMONSTRACAO (funciona sem coletar dados reais)
# ============================================================================

DEMO_LINPEAS = r"""
==========================( PEASS - linPEAS )==========================
Linux version 4.15.0-generic

[+] Sudo version
[+] Checking 'sudo -l'
User www-data may run the following commands:
    (root) NOPASSWD: /usr/bin/find

[+] SUID/SGID files
-rwsr-xr-x 1 root root 34456 /usr/bin/find
-rwsr-xr-x 1 root root 27608 /opt/legacy/backup_tool

[+] Interesting GROUP writable files
/etc/cron.d/legacy_backup.sh is writable

[+] Checking groups
uid=1000(www-data) groups=1000(www-data),999(docker)

[+] Capabilities
/usr/bin/python3.8 = cap_setuid+ep

[+] NFS exports
/srv/backup *(rw,sync,no_root_squash)

[+] Files with credentials
/var/www/html/config.php: DB_PASSWORD=SuperSecreta123

[+] .bash_history
mysql -u root -pRootPass2024 -e "show databases;"
""".strip()

DEMO_WINPEAS = r"""
==========================( WinPEAS )==========================
[+] Services information
Found unquoted service path: C:\Program Files\Legacy App\service.exe

[+] AlwaysInstallElevated
HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer -> AlwaysInstallElevated = 1

[+] Scheduled tasks
Scheduled task 'Backup' runs C:\Scripts\backup.ps1 - is writable by current user

[+] Token privileges
SeImpersonatePrivilege: Enabled

[+] AutoLogon
DefaultPassword: Adm1n2024!

[+] Unattend files
C:\Windows\Panther\unattend.xml found
""".strip()


# ============================================================================
# MAIN
# ============================================================================

def main() -> None:
    parser = argparse.ArgumentParser(
        description="EscalaMind BR - Analisador de saída do linPEAS/winPEAS para priorizar escalação de privilégio"
    )
    parser.add_argument("--input", help="Caminho do arquivo de texto com a saída do linPEAS/winPEAS")
    parser.add_argument("--stdin", action="store_true", help="Lê o texto de entrada padrão (stdin)")
    parser.add_argument("--demo", choices=["linux", "windows"], help="Roda com dados de demonstração embutidos (linux ou windows)")
    parser.add_argument("--os", choices=["auto", "linux", "windows"], default="auto", help="Sistema de origem do texto (default: detecção automática)")
    parser.add_argument("--output", default=None, help="Caminho do relatório em Markdown a ser gerado")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mostra a linha capturada e a explicação completa de cada achado")
    parser.add_argument("--top", type=int, default=None, help="Mostra apenas os N achados de maior severidade")
    parser.add_argument("--sim-confirmacao", action="store_true", help="Pula a confirmação interativa (uso em CI/scripts)")

    grupo_ia = parser.add_argument_group("Camada opcional de IA (síntese executiva)")
    grupo_ia.add_argument("--use-ai", action="store_true", help="Ativa a síntese executiva via LLM (requer --url ou variável de ambiente configurada)")
    grupo_ia.add_argument("--url", default=None, help="Endpoint de chat compatível com API OpenAI")
    grupo_ia.add_argument("--model", default="gpt-3.5-turbo", help="Nome do modelo a usar na síntese")
    grupo_ia.add_argument("--api-key-env", default="ESCALAMIND_API_KEY", help="Variável de ambiente com a API key")

    args = parser.parse_args()

    fontes_ativas = sum(bool(x) for x in [args.input, args.stdin, args.demo])
    if fontes_ativas == 0:
        parser.error("Informe uma fonte de dados: --input <arquivo>, --stdin ou --demo {linux,windows}.")
    if fontes_ativas > 1:
        parser.error("Use apenas UMA fonte de dados por vez.")

    exigir_confirmacao(pular=args.sim_confirmacao)

    if args.demo:
        texto = DEMO_LINPEAS if args.demo == "linux" else DEMO_WINPEAS
        sistema = args.demo
        origem_label = f"DADOS DE DEMONSTRAÇÃO ({args.demo})"
    elif args.stdin:
        texto = sys.stdin.read()
        origem_label = "entrada padrão (stdin)"
        sistema = args.os if args.os != "auto" else detectar_sistema(texto)
    else:
        if not os.path.isfile(args.input):
            print(f"{Fore.RED}[ERRO] Arquivo não encontrado: {args.input}{Style.RESET_ALL}")
            sys.exit(1)
        with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
            texto = f.read()
        origem_label = args.input
        sistema = args.os if args.os != "auto" else detectar_sistema(texto)

    print(f"{Fore.CYAN}Fonte:{Style.RESET_ALL} {origem_label}")
    print(f"{Fore.CYAN}Sistema:{Style.RESET_ALL} {sistema}\n")

    achados = analisar(texto, sistema)
    if args.top:
        achados = achados[: args.top]

    imprimir_achados(achados, verboso=args.verbose)

    sintese_ia = None
    if args.use_ai:
        api_key = os.environ.get(args.api_key_env)
        url = args.url
        if not url:
            print(f"{Fore.YELLOW}[Aviso] --use-ai foi passado mas --url não foi informado. Pulando a síntese de IA.{Style.RESET_ALL}\n")
        else:
            print(f"{Fore.CYAN}Consultando a IA para gerar a síntese executiva...{Style.RESET_ALL}")
            sintese_ia = sintese_com_ia(achados, url=url, api_key=api_key, model=args.model)
            if sintese_ia:
                print(f"\n{Fore.GREEN}Síntese da IA:{Style.RESET_ALL}\n{sintese_ia}\n")

    if args.output:
        gerar_relatorio_md(achados, args.output, sistema, sintese_ia)


if __name__ == "__main__":
    main()
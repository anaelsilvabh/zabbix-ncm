# NetCfg: configurações de rede no Zabbix 8.0

Coleta a configuração dos equipamentos, compara startup (ou candidate) com running e guarda
as 10 últimas versões, com seleção e comparação visual em **Monitoramento → Configurações de rede**.

| Plataforma (`{$NETCFG.PLATFORM}`) | Coleta | Compara com a running |
|---|---|---|
| `cisco_ios` (inclui WLC Catalyst 9800) | SSH | startup |
| `dell_force10` | SSH | startup |
| `dell_os10` (Dell PowerSwitch OS10, como S5224F-ON) | SSH | startup |
| `panos` | API HTTPS | candidate |
| `fortios` | SSH | só entre versões |
| `cisco_wlc` (AireOS) | SSH | só entre versões |
| `ruckus_zd` | SSH | só entre versões |

## Instalação

Os proxies precisam estar na versão 8.0, como o server (o template usa itens do tipo JSON).

### 1. Em cada proxy (ou no server, para hosts monitorados direto por ele)

Tudo fica em `/opt/zabbix/netcfg` (script, `netcfg.ini`, ambiente Python e versões). No
diretório de external scripts vai só um link. Copie a pasta `proxy/` para `/tmp/netcfg` no
proxy e execute como root:

```bash
cd /tmp/netcfg
sed -i 's/\r$//' netcfg_collect.py netcfg.ini.example requirements.txt   # CRLF do Windows
umask 022

install -d -m 755 /opt/zabbix
install -d -m 750 -o root -g zabbix /opt/zabbix/netcfg
install -d -m 700 -o zabbix -g zabbix /opt/zabbix/netcfg/state

python3 -m venv /opt/zabbix/netcfg/venv
/opt/zabbix/netcfg/venv/bin/pip install -r requirements.txt

install -m 750 -o root -g zabbix netcfg_collect.py /opt/zabbix/netcfg/
sed -i '1s|.*|#!/opt/zabbix/netcfg/venv/bin/python3|' /opt/zabbix/netcfg/netcfg_collect.py
# não sobrescreve um netcfg.ini já configurado
[ -f /opt/zabbix/netcfg/netcfg.ini ] || install -m 640 -o root -g zabbix netcfg.ini.example /opt/zabbix/netcfg/netcfg.ini

# confira o ExternalScripts do zabbix_proxy.conf; abaixo, o padrão de pacote
ln -sfn /opt/zabbix/netcfg/netcfg_collect.py /usr/lib/zabbix/externalscripts/netcfg_collect.py
```

Requer Python 3.9 ou superior. Edite o `/opt/zabbix/netcfg/netcfg.ini`: credenciais (use um
usuário somente leitura sempre que o equipamento permitir) e `hmac_key` (igual em todos os proxies).

Teste antes de configurar o Zabbix. A saída deve começar com `{"ok": 1`:

```bash
sudo -u zabbix /usr/lib/zabbix/externalscripts/netcfg_collect.py cisco_ios 10.0.0.1 default "" SW-TESTE | head -c 300
```

O teste grava a primeira versão de `SW-TESTE`; apague o arquivo dele em `/opt/zabbix/netcfg/state`.

As mensagens das bibliotecas são descartadas, porque o Zabbix juntaria o `stderr` ao JSON. Para
ver o detalhe de uma falha, rode o teste como root com `NETCFG_DEBUG=1` antes do comando. Atenção:
o teste como root cria o arquivo de versões como root; apague-o depois.

Se o teste der `Permission denied`, confira `id zabbix`. Quando `zabbix` é uma conta de domínio
(AD/SSSD), ela não faz parte do grupo local `zabbix`. Libere o acesso só para o UID que executa o
proxy, sem abrir os arquivos para o grupo primário do domínio:

```bash
U=$(ps -o uid= -p "$(pgrep -o zabbix_proxy)" | tr -d ' ')
setfacl -m u:$U:rx /opt/zabbix/netcfg /opt/zabbix/netcfg/netcfg_collect.py
setfacl -m u:$U:r /opt/zabbix/netcfg/netcfg.ini
setfacl -m u:$U:rwx /opt/zabbix/netcfg/state
```

Se o teste funcionar mas a coleta falhar pelo Zabbix em um sistema com SELinux (`getenforce`),
verifique os bloqueios com `ausearch -m avc -ts recent`.

### 2. Template

Em **Coleta de dados → Templates → Importar**, envie `template/template_netcfg.yaml`.
Associe o template **Network Config Backup** ao host e defina `{$NETCFG.PLATFORM}`.
Opcionais: `{$NETCFG.PROFILE}` (seção do ini), `{$NETCFG.PORT}`, `{$NETCFG.INTERVAL}`.
A coleta usa `{HOST.CONN}` (IP ou DNS da interface do host).

Para Dell OS10, o coletor desativa a paginação (`terminal length 0`) e não exige uma linha
`end` no fim da configuração. Se o switch usar uma conta diferente, crie uma seção própria no
`netcfg.ini` (por exemplo, `[dell_os10]`) com `username` e `password`, e defina
`{$NETCFG.PROFILE}=dell_os10` no host. Repita a seção em todos os proxies do grupo.

Comece com um equipamento de cada plataforma.

### 3. Módulo (no servidor web)

```bash
cp -r module/NetCfg /usr/share/zabbix/ui/modules/   # ajuste ao caminho do seu frontend
```

Em **Administração → Geral → Módulos**, clique em **Procurar diretório** e habilite
**Network Config Diff**. A página exige acesso a "Últimos dados"; cada usuário só vê os hosts
que tem permissão de ler.

## Alertas do template

- Falha na coleta, ou nenhuma coleta há `{$NETCFG.NODATA}` (3h).
- Running diferente da startup/candidate.
- Running alterada no último `{$NETCFG.CHANGE.TIME}` (1d).

## Pontos de atenção

- **As versões ficam no proxy** (`state_dir`), porque este Zabbix apaga todo histórico de itens
  após 1 dia (housekeeping global). Inclua a pasta no backup. Com proxy group, ela precisa ser
  compartilhada, senão cada proxy monta o próprio histórico.
- Se um equipamento ficar mais de 1 dia sem coleta, a tela fica sem versões até a próxima.
  Mantenha `{$NETCFG.INTERVAL}` em no máximo 12h.
- **Segredos são mascarados por padrões de texto.** Revise a saída de cada plataforma antes de
  liberar o acesso: um comando não previsto pode passar sem máscara. Quem lê o host vê a
  configuração.
- No **FortiGate**, troca de senha ou chave cifrada (`ENC`, chaves privadas) **não é detectada**,
  pois o equipamento recifra esses valores a cada exportação.
- Sem `known_hosts` no ini, a chave SSH do equipamento não é verificada.
- O FortiGate precisa de um usuário que veja a configuração completa; o `show` de um VDOM ou
  perfil restrito é parcial. Ambientes com múltiplos VDOMs não foram testados.
- A coleta do Ruckus ZoneDirector e do FortiGate usa shell interativo e ainda não foi validada
  em equipamento real.

## Testes

```bash
python -m unittest tests.test_collector
node --test tests/test_diff.js
```

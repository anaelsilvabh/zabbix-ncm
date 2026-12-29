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
Na ação manual descrita abaixo, a gravação usa o mesmo perfil definido em `{$NETCFG.PROFILE}`.
Esse perfil precisa ter permissão de escrita para salvar a configuração. Para manter a coleta
somente leitura, configure a ação com um perfil separado, conforme a seção 3.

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
Opcionais: `{$NETCFG.PROFILE}` (seção do ini), `{$NETCFG.SAVE.PROFILE}` (para a alternativa
com perfil separado), `{$NETCFG.PORT}`, `{$NETCFG.INTERVAL}`.
A coleta usa `{HOST.CONN}` (IP ou DNS da interface do host).

Para Dell OS10, o coletor desativa a paginação (`terminal length 0`) e não exige uma linha
`end` no fim da configuração. Se o switch usar uma conta diferente, crie uma seção própria no
`netcfg.ini` (por exemplo, `[dell_os10]`) com `username` e `password`, e defina
`{$NETCFG.PROFILE}=dell_os10` no host. Repita a seção em todos os proxies do grupo.

Comece com um equipamento de cada plataforma.

### 3. Ação manual no menu do host (opcional)

Crie em **Alertas → Scripts** um script com escopo **Ação manual do host**, tipo **Script** e
execução **Proxy**. Configure o acesso do host como **Leitura e escrita**, restrinja os grupos de
usuários autorizados e use:

```text
/usr/lib/zabbix/externalscripts/netcfg_collect.py save "{$NETCFG.PLATFORM}" "{HOST.CONN}" "{$NETCFG.PROFILE}" "{$NETCFG.PORT}"
```

Use uma confirmação explícita, por exemplo: `Copiar running para startup de {HOST.HOST}? A startup será sobrescrita.`
A ação está implementada somente para `cisco_ios`, `dell_force10` e `dell_os10`; ela compara
running/startup antes de gravar, não faz nada se forem iguais e relê ambas após a gravação para
confirmar o resultado. O perfil indicado por `{$NETCFG.PROFILE}` precisa existir no
`netcfg.ini` do proxy atribuído ao host e ter usuário/senha com privilégio de gravação. A ação
acompanha automaticamente alterações nessa macro, mas compartilhar o perfil também dá à conta
de coleta os privilégios de escrita que ela possuir no equipamento.

Como alternativa, para manter o perfil de coleta somente leitura, crie um perfil separado com
permissão de escrita no proxy, defina `{$NETCFG.SAVE.PROFILE}` nos hosts autorizados e substitua
`{$NETCFG.PROFILE}` por `{$NETCFG.SAVE.PROFILE}` no comando da ação. O perfil `netcfg_save`
do exemplo é opcional. A macro de gravação não é sincronizada automaticamente com a de coleta.

Como o script roda no proxy, habilite `EnableRemoteCommands=1` em `zabbix_proxy.conf` e reinicie
o proxy antes de usar a ação. Isso permite execução remota de scripts; avalie o impacto e limite
os usuários autorizados. Após gravar, os itens e alertas de coleta serão atualizados no próximo
ciclo agendado, não imediatamente.

Na instância de produção, a ação já foi criada para o grupo de hosts **REDES**, restrita ao grupo
de usuários **Zabbix administrators**, exigindo permissão de escrita no host e usando
`{$NETCFG.PROFILE}`. A disponibilidade da ação não garante que o perfil tenha permissão
de escrita no equipamento.

### 4. Módulo (no servidor web)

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
- No Cisco IOS, linhas `certificate <serial hexadecimal>` e suas referências `nvram:*.cer`
  são ignoradas na comparação e no histórico; alterações apenas nessas linhas não são detectadas.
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

#!/usr/bin/env python3
"""Zabbix external check and confirmed host action for network configurations.

Usage:
  netcfg_collect.py <platform> <address> [profile] [port] [host name]
  netcfg_collect.py save <platform> <address> [profile] [port] [host name]

Credentials are read from a local file, never passed on the command line.
The last versions are kept on local disk and sent to Zabbix in every payload, so they do not
depend on how long Zabbix keeps item history.
Errors are reported inside the JSON ({"ok": 0, "error": ...}) so Zabbix can alert on them.
"""
import base64
import configparser
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zlib

# realpath: Zabbix runs the script through a symlink in its ExternalScripts directory
BASE_DIR = os.path.dirname(os.path.realpath(__file__))
CONFIG_FILE = os.environ.get("NETCFG_CONFIG") or os.path.join(BASE_DIR, "netcfg.ini")
STATE_DIR = os.path.join(BASE_DIR, "state")
MAX_VERSIONS = 10
HIDDEN = "<oculto>"


class CollectError(Exception):
    pass


# --------------------------------------------------------------------------- masking

def _compile(*patterns):
    return [re.compile(p, re.I) for p in patterns]


CLI_PATTERNS = _compile(
    r"^\s*enable (?:secret|password)(?: level \d+)?(?: \d)? (\S+)",
    r"^\s*username \S+.*? (?:secret|password)(?: \d)? (\S+)",
    r"^\s*(?:password|secret)(?: level \d+)?(?: \d)? (\S+)\s*$",
    r"\bsnmp-server community (\S+)",
    r"^\s*snmp-server host \S+(?: vrf \S+)?(?: (?:traps|informs))?"
    r"(?: version (?:1|2c|3 (?:auth|noauth|priv)))? (\S+)",
    r"\bauth (?:md5|sha(?:-?\d+)?) (?:encrypted )?(\S+)",
    r"\bpriv (?:des|3des|aes(?: \d+)?) (\S+)",
    r"^\s*(?:tacacs-server|radius-server) .*?\bkey(?: \d)? (\S+)",
    r"\bserver-private .*?\bkey(?: \d)? (\S+)",
    r"^\s*key (?:[067] )(\S+)",
    r"^\s*key (?!chain\b|config-key\b|\d+\s*$)(\S+)\s*$",
    r"\bkey-string(?: \d)? (\S+)",
    r"\bcrypto isakmp key(?: \d)? (\S+)",
    r"\bpre-shared-key(?: (?:local|remote))?(?: address \S+(?: [\d.]+)? key)?(?: \d)? (\S+)",
    r"\bwpa-psk (?:ascii|hex)(?: \d)? (\S+)",
    r"\bneighbor \S+ password(?: \d)? (\S+)",
    r"\bmessage-digest-key \d+ md5(?: \d)? (\S+)",
    r"\bauthentication-key(?: \d+)?(?: md5)?(?: \d)? (\S+)",
    r"\bppp (?:chap|pap)\b.*?\bpassword(?: \d)? (\S+)",
    r"\b(?:standby|vrrp)(?: \d+)? authentication(?: md5 key-string| text)?(?: \d)? (?!md5\b)(\S+)",
)

WLC_PATTERNS = _compile(
    r"^config snmp community (?:create|delete|accessmode \w+|mode \w+|ipaddr \S+ \S+) (\S+)",
    r"^config snmp trapreceiver \w+ (\S+)",
    r"^config (?:radius|tacacs) \w+ add \d+ \S+ \d+ (?:ascii|hex) (\S+)",
    r"\bset-key (?:ascii|hex) (\S+)",
    r"^config (?:mgmtuser|netuser) (?:add|password) \S+ (\S+)",
    r"^config snmp v3user create \S+ \S+ \S+ \S+ (\S+)(?: (\S+))?",
)

RUCKUS_PATTERNS = _compile(
    r"^[\w \-]*(?:passphrase|password|secret|community|psk|key)[\w \-]*[=:][ \t]*(\S.*)$",
)

FORTI_PLAIN = re.compile(
    r"^\s*set (?:password|passwd|psksecret|secret|key|passphrase|auth-pwd|priv-pwd|"
    r"auth-password[\w-]*|md5-key|api-key|token) (?!ENC\b)(.+)$", re.I)
FORTI_ENC = re.compile(r"^(\s*set \S+ ENC )\S+.*$")
PEM_PRIVATE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)

PANOS_SECRET_TAGS = {
    "phash", "password", "key", "private-key", "secret", "community", "snmp-community-string",
    "authpwd", "privpwd", "bind-password", "passphrase", "psk", "authentication-key", "auth-password",
}


def placeholder(secret, key):
    """A keyed fingerprint lets a secret change show up in the diff without revealing it."""
    if not key:
        return HIDDEN
    digest = hmac.new(key.encode(), secret.encode("utf-8", "replace"), hashlib.sha256)
    return "<oculto:%s>" % digest.hexdigest()[:8]


def _mask_groups(line, pattern, key):
    match = pattern.search(line)
    if not match:
        return line
    for index in range(match.re.groups, 0, -1):
        secret = match.group(index)
        if secret is None or secret.startswith("<oculto"):
            continue
        start, end = match.span(index)
        line = line[:start] + placeholder(secret, key) + line[end:]
    return line


def mask_cli(lines, patterns, key):
    result = []
    for line in lines:
        for pattern in patterns:
            line = _mask_groups(line, pattern, key)
        result.append(line)
    return result


def mask_fortios(text, key):
    # ENC values and encrypted private keys are re-salted on every export, so a
    # fingerprint would report a change on every collection.
    text = PEM_PRIVATE.sub(HIDDEN, text)
    result, in_community = [], False
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped.startswith("config "):
            in_community = stripped == "config system snmp community"
        line = FORTI_ENC.sub(lambda m: m.group(1) + HIDDEN, line)
        line = _mask_groups(line, FORTI_PLAIN, key)
        if in_community:
            line = _mask_groups(line, re.compile(r'^\s*set name (.+)$'), key)
        result.append(line)
    return result


# --------------------------------------------------------------------------- normalization

VOLATILE = re.compile(
    r"^(Building configuration|Current [Cc]onfiguration ?[:.]|! Last configuration change|"
    r"! NVRAM config last updated|! Startup-config last updated|! No configuration change since|"
    r"Using \d+ out of \d+ bytes|Uncompressed configuration from \d+ bytes to \d+ bytes|"
    r"Time source is NTP|^\s*ntp clock-period(?:\s|$)|^\s*event manager detector routing bootup-delay(?:\s|$)|"
    r"^\s*digest secret(?:\s|$)|^\s*certificate self-signed(?:\s|$)|^\s*certificate ca(?:\s|$).*|^\s*quit\s*$|"
    r"!Time:|! Time:|#conf_file_ver=|\s*[!#])")
IOS_CERTIFICATE_REFERENCE = re.compile(
    r"^\s*certificate\s+[0-9a-f]{8,}(?:\s+nvram:\S+\.cer)?\s*$", re.I)


def normalize(platform, text, key):
    """Returns the masked text without the lines that change on every collection."""
    text = text.replace("\r\n", "\n").replace("\r", "")
    lines = []
    for line in text.split("\n"):
        line = line.rstrip()
        if VOLATILE.match(line):
            continue
        if platform == "cisco_ios" and IOS_CERTIFICATE_REFERENCE.match(line):
            continue
        if re.match(r"^\s*(?:[A-Fa-f0-9]{8}(?:[\s,]+[A-Fa-f0-9]{1,8})+|\s*[A-Fa-f0-9]{8})\s*$", line):
            continue
        lines.append(line)
    if platform == "fortios":
        lines = mask_fortios("\n".join(lines), key)
    elif platform == "cisco_wlc":
        lines = mask_cli(lines, WLC_PATTERNS, key)
    elif platform == "ruckus_zd":
        lines = mask_cli(lines, RUCKUS_PATTERNS, key)
    else:
        lines = mask_cli(lines, CLI_PATTERNS, key)
    return "\n".join(lines).strip("\n")


def normalize_panos(xml_text, key):
    root = ET.fromstring(xml_text)
    if root.get("status") != "success":
        raise CollectError("API PAN-OS recusou a consulta")
    config = root.find("./result/config")
    if config is None:
        raise CollectError("resposta PAN-OS sem <config>")
    for element in config.iter():
        # edit metadata present only in the candidate configuration
        for attribute in ("dirtyId", "admin", "time", "loc"):
            element.attrib.pop(attribute, None)
        if element.tag in PANOS_SECRET_TAGS and element.text and element.text.strip():
            element.text = placeholder(element.text.strip(), key)
    ET.indent(config, space="  ")
    return ET.tostring(config, encoding="unicode").strip()


def comparable(text):
    return [line for line in text.split("\n") if line.strip() not in ("", "!")]


# --------------------------------------------------------------------------- collection

def collect_netmiko(platform, host, port, cred):
    from netmiko import ConnectHandler

    params = netmiko_params(platform, host, port, cred)
    commands = netmiko_commands(platform)
    with ConnectHandler(**params) as device:
        if platform != "cisco_wlc" and cred.get("enable"):
            device.enable()
        if platform == "dell_os10":
            device.disable_paging()
        return {name: device.send_command(command, read_timeout=90)
                for name, command in commands.items()}


def netmiko_params(platform, host, port, cred):
    params = {
        "device_type": platform, "host": host, "port": port,
        "username": cred["username"], "password": cred["password"],
        "secret": cred.get("enable", ""), "conn_timeout": 20,
    }
    if cred.get("known_hosts"):
        params.update(ssh_strict=True, system_host_keys=False, alt_host_keys=True,
                      alt_key_file=cred["known_hosts"])
    return params


def netmiko_commands(platform):
    if platform == "cisco_wlc":
        return {"running": "show run-config commands"}
    if platform == "dell_os10":
        return {
            "running": "show running-configuration",
            "startup": "show startup-configuration",
        }
    return {"running": "show running-config", "startup": "show startup-config"}


PAGER = re.compile(r"-{2,}\s?More\s?-{2,}|Press any key to continue[^\n]*")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x08")
PROMPT = r"(?:^|\n)[\w.\-]+(?: \([^)\n]*\))? ?[#$>] ?$"


def read_until(channel, pattern, timeout=60, settle=0.5):
    """Reads an interactive shell, answering pagers, until the output ends with pattern."""
    buffer, deadline = "", time.monotonic() + timeout
    matched_at = None
    while time.monotonic() < deadline:
        if channel.recv_ready():
            chunk = channel.recv(65535)
            if not chunk:
                break
            buffer += ANSI.sub("", chunk.decode("utf-8", "replace"))
            matched_at = None
            if PAGER.search(buffer[-200:]):
                tail = PAGER.sub("", buffer[-200:])
                buffer = buffer[:-200] + tail
                channel.send(" ")
            deadline = time.monotonic() + timeout
            continue
        if re.search(pattern, buffer[-200:].replace("\r", ""), re.I):
            # a config line can look like a prompt at a packet boundary
            matched_at = matched_at or time.monotonic()
            if time.monotonic() - matched_at >= settle:
                return re.sub(r"\r {2,}\r", "", buffer)
        elif channel.closed:
            break
        time.sleep(0.05)
    raise CollectError("tempo esgotado aguardando o equipamento")


def command_output(channel, command):
    channel.send(command + "\n")
    text = read_until(channel, PROMPT).replace("\r\n", "\n").replace("\r", "")
    lines = text.split("\n")
    # first line is the command echo, last one is the prompt
    return "\n".join(lines[1:-1])


def collect_shell(platform, host, port, cred):
    import paramiko

    client = paramiko.SSHClient()
    if cred.get("known_hosts"):
        client.load_host_keys(cred["known_hosts"])
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, port=port, username=cred["username"], password=cred["password"],
                   look_for_keys=False, allow_agent=False, timeout=20)
    try:
        channel = client.invoke_shell(width=500, height=1000)
        if platform == "fortios":
            read_until(channel, PROMPT)
            return {"running": command_output(channel, "show")}
        # ZoneDirector asks for the credentials again inside the SSH session
        first = read_until(channel, r"login: ?$|" + PROMPT)
        if re.search(r"login: ?$", first, re.I):
            channel.send(cred["username"] + "\n")
            read_until(channel, r"password: ?$")
            channel.send(cred["password"] + "\n")
            read_until(channel, PROMPT)
        channel.send("enable\n")
        read_until(channel, PROMPT)
        return {"running": command_output(channel, "show config")}
    finally:
        client.close()


def collect_panos(host, port, cred, key):
    import requests

    verify = cred.get("verify_tls", "yes").lower() not in ("no", "false", "0")
    result = {}
    for name in ("running", "candidate"):
        response = requests.post(
            "https://%s:%d/api/" % (host, port),
            headers={"X-PAN-KEY": cred["api_key"]},
            data={"type": "op", "cmd": "<show><config><%s></%s></config></show>" % (name, name)},
            verify=verify, timeout=60)
        response.raise_for_status()
        result[name] = normalize_panos(response.content, key)
    return result


REQUIRED_LINE = {
    "cisco_ios": r"^end\s*$",
    "dell_force10": r"^end\s*$",
    "fortios": r"^config system global",
    "cisco_wlc": r"^\s*config ",
    "ruckus_zd": r"\S",
}
SAVE_PLATFORMS = {"cisco_ios", "dell_force10", "dell_os10"}
CLI_ERROR = re.compile(
    r"^\s*(?:%\s*(?:error|invalid|incomplete)\b|"
    r"(?:invalid input|incomplete command|command not found|"
    r"access denied|permission denied)\b)",
    re.I | re.M,
)
DEFAULT_PORT = {"panos": 443}


# --------------------------------------------------------------------------- versions

def state_path(state_dir, host_id):
    safe = re.sub(r"[^\w.-]", "_", host_id)[:80]
    return os.path.join(state_dir, "%s-%s.json" % (safe, hashlib.sha256(host_id.encode()).hexdigest()[:8]))


def load_archive(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return {}
    except ValueError:
        # overwriting a damaged file would silently lose the history
        raise CollectError("arquivo de versoes corrompido: %s" % path)


def save_archive(path, archive):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        json.dump(archive, stream)
    os.replace(temporary, path)


def add_versions(archive, configs, clock):
    """Prepends each configuration that differs from the newest stored one."""
    for name, text in configs.items():
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        versions = archive.get(name, [])
        if not versions or versions[0]["h"] != digest:
            packed = base64.b64encode(zlib.compress(text.encode("utf-8"), 9)).decode("ascii")
            archive[name] = [{"h": digest, "clock": clock, "z": packed}] + versions[:MAX_VERSIONS - 1]
    return archive


def build_payload(configs, path, clock):
    archive = add_versions(load_archive(path), configs, clock)
    save_archive(path, archive)
    payload = {"ok": 1, "unsaved": 0, "archive": archive}
    for saved in ("startup", "candidate"):
        if saved in configs:
            payload["unsaved"] = int(comparable(configs["running"]) != comparable(configs[saved]))
    running = archive.get("running", [])
    if len(running) > 1:
        payload["age"] = max(0, clock - running[0]["clock"])
    return payload


def collect(platform, host, port, cred, key):
    """Returns {"running": text, ...} already normalized and masked."""
    if platform == "panos":
        return collect_panos(host, port, cred, key)
    if platform in ("cisco_ios", "dell_force10", "dell_os10", "cisco_wlc"):
        raw = collect_netmiko(platform, host, port, cred)
    elif platform in ("fortios", "ruckus_zd"):
        raw = collect_shell(platform, host, port, cred)
    else:
        raise CollectError("plataforma desconhecida: %s" % platform)

    return validate_configs(platform, raw, key)


def validate_configs(platform, raw, key):
    configs = {}
    for name, text in raw.items():
        text = text.replace("\r", "")
        if platform == "dell_os10":
            complete = bool(text.strip()) and not CLI_ERROR.search(text)
        else:
            complete = bool(re.search(REQUIRED_LINE[platform], text, re.M))
        if not complete:
            # never store a partial or error output as if it were a new version
            raise CollectError("saida de '%s' incompleta ou sem privilegio" % name)
        configs[name] = normalize(platform, text, key)
    return configs


def save_startup(platform, host, port, cred, key):
    if platform not in SAVE_PLATFORMS:
        raise CollectError("gravar running na startup nao e suportado para: %s" % platform)
    if not cred.get("username") or not cred.get("password"):
        raise CollectError("perfil de gravacao sem usuario ou senha")

    from netmiko import ConnectHandler

    commands = netmiko_commands(platform)
    params = netmiko_params(platform, host, port, cred)
    with ConnectHandler(**params) as device:
        if cred.get("enable"):
            device.enable()
        if platform == "dell_os10":
            device.disable_paging()

        before_raw = {
            name: device.send_command(command, read_timeout=90)
            for name, command in commands.items()
        }
        before = validate_configs(platform, before_raw, key)
        if comparable(before["running"]) == comparable(before["startup"]):
            return {"ok": 1, "saved": 0, "message": "Running e startup ja estao iguais; nada foi gravado."}

        device.save_config()

        after_raw = {
            name: device.send_command(command, read_timeout=90)
            for name, command in commands.items()
        }
        after = validate_configs(platform, after_raw, key)
        if comparable(after["running"]) != comparable(after["startup"]):
            raise CollectError("a diferenca entre running e startup continua apos a gravacao")

    return {
        "ok": 1,
        "saved": 1,
        "message": "Running gravada na startup e validada com sucesso.",
    }


def load_credentials(profile, path=CONFIG_FILE):
    parser = configparser.ConfigParser(interpolation=None)
    if not parser.read(path, encoding="utf-8"):
        raise CollectError("arquivo de credenciais nao encontrado: %s" % path)
    if not parser.has_section(profile):
        raise CollectError("perfil inexistente: %s" % profile)
    general = {
        "hmac_key": parser.get("general", "hmac_key", fallback=""),
        "state_dir": parser.get("general", "state_dir", fallback="") or STATE_DIR,
    }
    return dict(parser.items(profile)), general


def main(argv):
    path = None
    save_mode = len(argv) > 1 and argv[1] == "save"
    try:
        if len(argv) < (4 if save_mode else 3):
            raise CollectError(
                "uso: netcfg_collect.py [save] <plataforma> <endereco> [perfil] [porta] [host]")
        args = argv[2:] if save_mode else argv[1:]
        args += [""] * (5 - len(args))
        platform, host, profile, port, host_id = args[:5]
        port = int(port) if port else DEFAULT_PORT.get(platform, 22)
        if save_mode:
            if not profile:
                raise CollectError("informe um perfil de gravacao")
            cred, general = load_credentials(profile)
            payload = save_startup(platform, host, port, cred, general["hmac_key"])
        else:
            cred, general = load_credentials(profile or "default")
            path = state_path(general["state_dir"], host_id or host)
            configs = collect(platform, host, port, cred, general["hmac_key"])
            payload = build_payload(configs, path, int(time.time()))
    except CollectError as error:
        payload = {"ok": 0, "error": str(error)}
    except Exception as error:  # library messages may echo device output; report the type only
        operation = "gravacao" if save_mode else "coleta"
        payload = {"ok": 0, "error": "falha na %s (%s)" % (operation, type(error).__name__)}
    if not payload["ok"] and path:
        # keep the stored versions visible while the device is unreachable
        try:
            archive = load_archive(path)
            if archive:
                payload["archive"] = archive
        except (CollectError, OSError):
            pass
    print(json.dumps(payload, ensure_ascii=True))


if __name__ == "__main__":
    # Zabbix appends stderr to an external check's value: library warnings would break the JSON.
    if not os.environ.get("NETCFG_DEBUG"):
        sys.stderr = open(os.devnull, "w")
    main(sys.argv)

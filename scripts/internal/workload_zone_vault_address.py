#!/usr/bin/env -S python3 -I
"""Validate a workload-zone Vault address as ES does.

When run as a program, it reads a JSON list of address strings on standard
input and writes a JSON list of error sentences on standard output, one per
address, with an empty string for an accepted address.
"""
import ipaddress
import json
import sys

ADDRESS_GENERIC = "workload-zone vault address must be a valid absolute https URL"
ADDRESS_REQUIRED = "workload-zone vault address is required"
ADDRESS_HOST_REQUIRED = "workload-zone vault address must include a host name, such as https://vault.example:8200"
ADDRESS_PLACEHOLDER = "workload-zone vault address must have the real host name in place of <...>"
ADDRESS_HOST_RULE = (
    "workload-zone vault address must have a host name of letters, digits, '.', '-' and '_', "
    "or an IPv6 address in brackets"
)
ADDRESS_USER = "workload-zone vault address must not include a user name or password; write https://vault.example:8200"
ADDRESS_PORT = "workload-zone vault address port must be a number from 1 to 65535, or leave the port out"
ADDRESS_QUERY = "workload-zone vault address must not include a query; write https://vault.example:8200"
ADDRESS_FRAGMENT = "workload-zone vault address must not include a fragment; write https://vault.example:8200"
ADDRESS_PATH = "workload-zone vault address must not end in /v1 or /v1/; leave /v1 out"

GO_SPACE = (
    "\t\n\v\f\r \u0085\u00a0\u1680"
    + "".join(chr(code) for code in range(0x2000, 0x200b))
    + "\u2028\u2029\u202f\u205f\u3000"
)
ASCII_HEX = frozenset("0123456789abcdefABCDEF")
HOST_RAW_ALLOWED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "-_.~!$&'()*+,;=:[]<>\""
)
ZONE_RAW_ALLOWED = HOST_RAW_ALLOWED - frozenset("/?@")
NAME_ALLOWED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
USERINFO_ALLOWED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "-._~!$&'()*+,;=%:@"
)


def trim_go_space(text):
    return text.strip(GO_SPACE)


def percent_escape_valid(text, index):
    if index + 2 >= len(text):
        return False
    return text[index + 1] in ASCII_HEX and text[index + 2] in ASCII_HEX


def percent_escapes_valid(text):
    index = 0
    while index < len(text):
        if text[index] != "%":
            index += 1
            continue
        if not percent_escape_valid(text, index):
            return False
        index += 3
    return True


def unescape_path(text):
    result = []
    index = 0
    while index < len(text):
        if text[index] == "%":
            result.append(chr(int(text[index + 1:index + 3], 16)))
            index += 3
            continue
        result.append(text[index])
        index += 1
    return "".join(result)


def go_unescape(text, mode):
    if mode == "zone":
        raw_allowed = ZONE_RAW_ALLOWED
    else:
        raw_allowed = HOST_RAW_ALLOWED
    result = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "%":
            if not percent_escape_valid(text, index):
                return None
            value = int(text[index + 1:index + 3], 16)
            if mode == "host" and int(text[index + 1], 16) < 8 and text[index:index + 3] != "%25":
                return None
            if mode == "zone" and text[index:index + 3] != "%25":
                if value != 0x20 and chr(value) not in HOST_RAW_ALLOWED:
                    return None
            result.append(chr(value))
            index += 3
            continue
        if mode in ("host", "zone") and ord(char) < 0x80 and char not in raw_allowed:
            return None
        result.append(char)
        index += 1
    return "".join(result)


def valid_optional_port(text):
    if text == "":
        return True
    if not text.startswith(":"):
        return False
    for char in text[1:]:
        if char < "0" or char > "9":
            return False
    return True


def valid_vault_port(port):
    if len(port) > 1 and port[0] == "0":
        return False
    if len(port) > 5 or (len(port) == 5 and port > "65535"):
        return False
    return port != "0"


def go_get_scheme(text):
    for index, char in enumerate(text):
        if "a" <= char <= "z" or "A" <= char <= "Z":
            continue
        if "0" <= char <= "9" or char in "+-.":
            if index == 0:
                return "", text
            continue
        if char == ":":
            if index == 0:
                return None
            return text[:index].lower(), text[index + 1:]
        return "", text
    return "", text


def netip_accepts_ipv6(text):
    ip_part, separator, zone = text.partition("%")
    if separator and zone == "":
        return False
    try:
        ipaddress.IPv6Address(ip_part)
    except ValueError:
        return False
    return True


def parse_host(host, address):
    open_bracket = host.rfind("[")
    if open_bracket > 0:
        return None, ADDRESS_GENERIC
    if open_bracket == 0:
        close_bracket = host.rfind("]")
        if close_bracket < 0:
            return None, ADDRESS_GENERIC
        colon_port = host[close_bracket + 1:]
        if not valid_optional_port(colon_port):
            return None, ADDRESS_PORT if address.lower().startswith("https://") else ADDRESS_GENERIC
        unescaped_colon_port = go_unescape(colon_port, "host")
        if unescaped_colon_port is None:
            return None, ADDRESS_GENERIC
        hostname = host[1:close_bracket]
        zone_index = hostname.find("%25")
        if zone_index >= 0:
            host_part = go_unescape(hostname[:zone_index], "host")
            zone_part = go_unescape(hostname[zone_index:], "zone")
            if host_part is None or zone_part is None:
                return None, ADDRESS_GENERIC
            unescaped_hostname = host_part + zone_part
        else:
            unescaped_hostname = go_unescape(hostname, "host")
            if unescaped_hostname is None:
                return None, ADDRESS_GENERIC
        if not netip_accepts_ipv6(unescaped_hostname):
            return None, ADDRESS_GENERIC
        parsed_host = "[" + unescaped_hostname + "]" + unescaped_colon_port
        bracketed = True
    else:
        first_colon = host.find(":")
        if first_colon != -1:
            colon_port = host[first_colon:]
            if not valid_optional_port(colon_port):
                return None, ADDRESS_PORT if address.lower().startswith("https://") else ADDRESS_GENERIC
        unescaped_host = go_unescape(host, "host")
        if unescaped_host is None:
            return None, ADDRESS_GENERIC
        parsed_host = unescaped_host
        bracketed = False

    last_colon = parsed_host.rfind(":")
    if last_colon != -1 and valid_optional_port(parsed_host[last_colon:]):
        host_part = parsed_host[:last_colon]
        port = parsed_host[last_colon + 1:]
    else:
        host_part = parsed_host
        port = ""
    if host_part.startswith("[") and host_part.endswith("]"):
        hostname = host_part[1:-1]
    else:
        hostname = host_part
    return (parsed_host, hostname, port, bracketed), None


def valid_userinfo(text):
    for char in text:
        if char not in USERINFO_ALLOWED:
            return False
    return True


def validate_workload_zone_vault_address(address):
    address = trim_go_space(address)
    if address == "":
        return ADDRESS_REQUIRED
    before_fragment, hash_separator, fragment = address.partition("#")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in before_fragment):
        return ADDRESS_GENERIC
    scheme_result = go_get_scheme(before_fragment)
    if scheme_result is None:
        return ADDRESS_GENERIC
    scheme, rest = scheme_result
    if scheme != "https":
        return ADDRESS_GENERIC
    if rest.endswith("?") and rest.count("?") == 1:
        force_query = True
        query = ""
        rest = rest[:-1]
    else:
        force_query = False
        rest, _, query = rest.partition("?")
    if not rest.startswith("//"):
        return ADDRESS_GENERIC
    body = rest[2:]
    slash = body.find("/")
    if slash >= 0:
        authority, raw_path = body[:slash], body[slash:]
    else:
        authority, raw_path = body, ""
    last_at = authority.rfind("@")
    if last_at >= 0:
        userinfo = authority[:last_at]
        host = authority[last_at + 1:]
    else:
        userinfo = None
        host = authority
    parsed_host, parse_error = parse_host(host, address)
    if parse_error is not None:
        return parse_error
    if userinfo is not None:
        if not valid_userinfo(userinfo):
            return ADDRESS_GENERIC
        if ":" in userinfo:
            username, password = userinfo.split(":", 1)
            if not percent_escapes_valid(username) or not percent_escapes_valid(password):
                return ADDRESS_GENERIC
        elif not percent_escapes_valid(userinfo):
            return ADDRESS_GENERIC
    if not percent_escapes_valid(raw_path):
        return ADDRESS_GENERIC
    decoded_path = unescape_path(raw_path)
    if fragment != "" and not percent_escapes_valid(fragment):
        return ADDRESS_GENERIC
    parsed_host, hostname, port, bracketed = parsed_host
    if parsed_host == "":
        return ADDRESS_GENERIC
    if hostname == "":
        return ADDRESS_HOST_REQUIRED
    if "<" in hostname or ">" in hostname:
        return ADDRESS_PLACEHOLDER
    if bracketed:
        if "%" in hostname:
            return ADDRESS_HOST_RULE
    elif not hostname or any(char not in NAME_ALLOWED for char in hostname):
        return ADDRESS_HOST_RULE
    if userinfo is not None:
        return ADDRESS_USER
    if (port == "" and parsed_host.endswith(":")) or (port != "" and not valid_vault_port(port)):
        return ADDRESS_PORT
    if query != "" or force_query:
        return ADDRESS_QUERY
    if hash_separator != "":
        return ADDRESS_FRAGMENT
    if decoded_path.endswith("/v1") or decoded_path.endswith("/v1/"):
        return ADDRESS_PATH
    return ""


if __name__ == "__main__":
    values = json.load(sys.stdin)
    if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
        raise SystemExit("expected a JSON list of address strings")
    errors = [validate_workload_zone_vault_address(value) for value in values]
    json.dump(errors, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")

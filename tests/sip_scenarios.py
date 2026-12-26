"""Build one-request SIPp scenarios from synthetic ASCII test data."""

import re
from pathlib import Path


TRANSACTION_HEADERS = {"via", "from", "to", "call-id", "cseq", "v", "f", "t", "i", "l"}


def extra_headers(headers: dict[str, str], body: str) -> str:
    if any(not re.fullmatch(r"[A-Za-z0-9-]+", name) for name in headers):
        raise ValueError("Invalid SIP header name")
    names = {name.lower() for name in headers}
    if len(names) != len(headers):
        raise ValueError("Duplicate SIP header")
    if names.intersection(TRANSACTION_HEADERS | {"content-length"}):
        raise ValueError("SIP transaction and Content-Length headers are generated")
    if any(not re.fullmatch(r"[ -~]{1,1024}", value) for value in headers.values()):
        raise ValueError("SIP header values must be printable ASCII")
    # SIPp interprets brackets as keywords and CDATA ends at this delimiter.
    payload = "".join(headers.values()) + body
    if any(character in payload for character in ("[", "]", "\r", "\x00")):
        raise ValueError("Use plain ASCII SIP values and LF line endings")
    if not re.fullmatch(r"[ -~\n]{0,4096}", body):
        raise ValueError("SIP test body must be printable ASCII and at most 4096 characters")
    return "".join(f"{name}: {value}\n" for name, value in headers.items())


def request_scenario(
    path: Path, *, method: str, uri: str, expected_status: int,
    headers: dict[str, str], body: str = "",
) -> Path:
    if not re.fullmatch(r"[A-Z]{1,24}", method) or method in {"INVITE", "ACK", "CANCEL", "BYE"}:
        raise ValueError("Use a standalone SIP method")
    match = re.fullmatch(r"sip:[A-Za-z0-9_.+-]{1,64}@127\.0\.0\.1:([0-9]{1,5})", uri)
    if match is None or not 1 <= int(match[1]) <= 65535:
        raise ValueError("Use a SIP Request-URI with an explicit IPv4 loopback port")
    if not 200 <= expected_status <= 699:
        raise ValueError("Expected a final SIP response code")
    if not any(name.lower() == "max-forwards" for name in headers):
        headers = {"Max-Forwards": "70", **headers}
    extra = extra_headers(headers, body)
    path.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<scenario name="Standalone UAC">
  <send retrans="500"><![CDATA[
{method} {uri} SIP/2.0
Via: SIP/2.0/UDP [local_ip]:[local_port];branch=[branch]
From: <sip:probe@[local_ip]>;tag=[call_number]
To: <{uri}>
Call-ID: [call_id]
CSeq: 1 {method}
{extra}Content-Length: [len]

{body}]]></send>
  <recv response="{expected_status}" timeout="6000"/>
</scenario>
""", encoding="utf-8")
    return path


def response_scenario(
    path: Path, *, method: str, status: int | None,
    headers: dict[str, str], reason: str = "Test reply", delay_ms: int = 0,
) -> Path:
    if not re.fullmatch(r"[A-Z]{1,24}", method):
        raise ValueError("Invalid SIP method")
    if not 0 <= delay_ms <= 3000:
        raise ValueError("SIP response delay must be between 0 and 3000 ms")
    extra = extra_headers(headers, "")
    if not re.fullmatch(r"[A-Za-z0-9 -]{1,80}", reason):
        raise ValueError("Invalid SIP reason phrase")
    response = ""
    if status is not None:
        if not 200 <= status <= 699:
            raise ValueError("Expected a final SIP response code")
        response = f"""
  <pause milliseconds="{delay_ms}"/>
  <send><![CDATA[
SIP/2.0 {status} {reason}
{extra}[last_Via:]
[last_From:]
[last_To:];tag=uas-[call_number]
[last_Call-ID:]
[last_CSeq:]
Content-Length: 0

]]></send>"""
    path.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<scenario name="Standalone UAS">
  <recv request="{method}"/>{response}
</scenario>
""", encoding="utf-8")
    return path

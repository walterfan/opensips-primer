from pathlib import Path

import pytest

from sip_scenarios import request_scenario, response_scenario

SCENARIOS = Path(__file__).resolve().parent / "scenarios"


def headers(message: str, name: str) -> list[str]:
    head = message.split("\n\n", 1)[0]
    values = []
    for line in head.splitlines()[1:]:
        field, _, value = line.partition(":")
        if field.lower() == name.lower():
            values.append(value.strip())
    return values


def start_line(message: str) -> str:
    return message.splitlines()[0]


@pytest.mark.parametrize(("hops", "status"), [(70, 200), (0, 483)])
def test_local_options(sip_lab, hops, status):
    scenario = request_scenario(
        sip_lab.artifacts / "options.xml", method="OPTIONS",
        uri=f"sip:probe@127.0.0.1:{sip_lab.ports['proxy']}",
        expected_status=status, headers={"Max-Forwards": str(hops)},
    )
    sip_lab.run_uac(scenario)

    reply, = sip_lab.received("uac")
    assert start_line(reply).startswith(f"SIP/2.0 {status} ")
    assert headers(reply, "CSeq") == ["1 OPTIONS"]
    assert len(headers(reply, "Via")) == 1
    assert headers(reply, "Via")[0].startswith(f"SIP/2.0/UDP 127.0.0.1:{sip_lab.ports['uac']};")


def test_invite_dialog_through_proxy(sip_lab):
    uas = sip_lab.start_uas(SCENARIOS / "dialog-uas.xml")
    sip_lab.run_uac(SCENARIOS / "dialog-uac.xml")
    sip_lab.finish_uas(uas)

    invite, ack, bye = sip_lab.received("uas")
    proxy = f"127.0.0.1:{sip_lab.ports['proxy']}"
    target = f"sip:uas@127.0.0.1:{sip_lab.ports['uas']}"
    assert start_line(invite) == f"INVITE sip:1001@{proxy} SIP/2.0"
    assert start_line(ack) == f"ACK {target} SIP/2.0"
    assert start_line(bye) == f"BYE {target} SIP/2.0"
    assert headers(invite, "X-Test-Scenario") == ["proxy-dialog"]

    record_route, = headers(invite, "Record-Route")
    assert record_route.startswith(f"<sip:{proxy};")
    assert ";lr" in record_route
    assert not headers(ack, "Route")
    assert not headers(bye, "Route")

    for request, cseq in zip((invite, ack, bye), ("1 INVITE", "1 ACK", "2 BYE")):
        via = headers(request, "Via")
        assert len(via) == 2
        assert via[0].startswith(f"SIP/2.0/UDP {proxy};")
        assert via[1].startswith(f"SIP/2.0/UDP 127.0.0.1:{sip_lab.ports['uac']};")
        assert headers(request, "CSeq") == [cseq]
        assert headers(request, "Max-Forwards") == ["69"]
        assert headers(request, "Call-ID") == headers(invite, "Call-ID")

    replies = [reply for reply in sip_lab.received("uac") if not start_line(reply).startswith("SIP/2.0 100 ")]
    ringing, answer, hangup = replies
    assert [start_line(reply) for reply in replies] == [
        "SIP/2.0 180 Ringing", "SIP/2.0 200 OK", "SIP/2.0 200 OK",
    ]
    assert [headers(reply, "CSeq") for reply in replies] == [["1 INVITE"], ["1 INVITE"], ["2 BYE"]]
    for reply in replies:
        assert headers(reply, "Call-ID") == headers(invite, "Call-ID")
        assert len(headers(reply, "Via")) == 1
        assert headers(reply, "Via")[0].startswith(f"SIP/2.0/UDP 127.0.0.1:{sip_lab.ports['uac']};")

    assert headers(answer, "Record-Route") == [record_route]
    assert headers(answer, "Contact") == [f"<{target}>"]
    to, = headers(answer, "To")
    assert ";tag=uas-" in to
    assert headers(ack, "To") == headers(bye, "To") == [to]


@pytest.mark.parametrize(
    ("uas_status", "expected_status"),
    [(480, 480), (None, 408)],
    ids=["forward-rejection", "no-uas-reply"],
)
def test_forwarded_message(sip_lab, uas_status, expected_status):
    body = "synthetic SIP test message"
    uri = f"sip:1001@127.0.0.1:{sip_lab.ports['proxy']}"
    uac_xml = request_scenario(
        sip_lab.artifacts / "message-uac.xml", method="MESSAGE", uri=uri,
        expected_status=expected_status,
        headers={"Content-Type": "text/plain", "X-Test-Scenario": "proxy-message"},
        body=body,
    )
    uas_xml = response_scenario(
        sip_lab.artifacts / "message-uas.xml", method="MESSAGE", status=uas_status,
        headers={"X-Test-Origin": "sipp-uas"}, reason="Temporarily Unavailable", delay_ms=50,
    )

    uas = sip_lab.start_uas(uas_xml)
    sip_lab.run_uac(uac_xml)
    sip_lab.finish_uas(uas)

    request, = sip_lab.received("uas")
    reply, = sip_lab.received("uac")
    assert start_line(request) == f"MESSAGE {uri} SIP/2.0"
    assert headers(request, "X-Test-Scenario") == ["proxy-message"]
    assert headers(request, "Max-Forwards") == ["69"]
    assert headers(request, "Content-Type") == ["text/plain"]
    assert headers(request, "Content-Length") == [str(len(body))]
    assert request.split("\n\n", 1)[1].strip("\n") == body
    assert start_line(reply).startswith(f"SIP/2.0 {expected_status} ")
    assert headers(reply, "CSeq") == ["1 MESSAGE"]
    assert headers(reply, "Call-ID") == headers(request, "Call-ID")
    assert headers(reply, "X-Test-Origin") == (["sipp-uas"] if uas_status else [])

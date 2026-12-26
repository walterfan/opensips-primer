# OpenSIPS SIP routing tests

Pytest drives a real OpenSIPS process and SIPp over UDP on `127.0.0.1`. These are integration tests for the OpenSIPS routing DSL. Each case gets its own config, ports, processes, and artifacts.

```text
Local handling        SIPp UAC <--> OpenSIPS
Proxy and dialogs     SIPp UAC <--> OpenSIPS <--> SIPp UAS
```

## Run against your checkout

Use uv, Python 3.10 or newer, an OpenSIPS binary with UDP transport and matching `sl`, `tm`, `rr`, `maxfwd`, and `sipmsgops` modules, and SIPp. The harness accepts an in-tree build or an installed OpenSIPS. Run the tools in the same network namespace, for example on Linux or inside a single Linux container on macOS.

```sh
./run-test.sh
```

The script runs pytest from the project directory and forwards arguments such as `-k invite_dialog` and `--pcap-interface=lo`. Each invocation prints a fresh directory such as `artifacts/run.2026-12-26_09-30-00.A1b2C3`, named with the local date and time plus a unique suffix. It contains `junit.xml` and the per-case files under `cases/`. uv installs the test dependencies from `uv.lock`. Run `uv sync --locked` to prepare the environment separately.

For a minimal source build on Linux, install the checkout's build prerequisites (a C toolchain, GNU Make, Flex, Bison, and OpenSSL development headers). Build the core and the modules used by the fixture.

```sh
make -C "$HOME/workspace/rtc/opensips-3.3" -j4 all \
  modules="modules/sl modules/tm modules/rr modules/maxfwd modules/sipmsgops"
```

The runner defaults to `~/workspace/rtc/opensips-3.3/opensips`, its `modules` directory, and `~/workspace/rtc/sipp/sipp`. Set `OPENSIPS_BIN`, `OPENSIPS_MODULES`, and `SIPP_BIN` in the environment or pass `--opensips-bin`, `--opensips-modules`, and `--sipp-bin` to select another build. For a standard installation on PATH, run `OPENSIPS_BIN=opensips OPENSIPS_MODULES= SIPP_BIN=sipp ./run-test.sh`. Use `-k local_options`, `-k invite_dialog`, or `-k forwarded_message` to select cases.

The test runner records the rendered DSL configuration, config check output, process logs, and SIPp message traces under the case directory. Add `--pcap-interface=lo` on Linux or `--pcap-interface=lo0` on macOS for a per-case `sip.pcap`. This requires `tcpdump` with immediate-mode support and permission to capture on loopback.

For a standalone run, `tests/opensips.cfg` listens on `127.0.0.1:5060` and forwards to a UAS on `127.0.0.1:5064`. If your build needs an explicit module path, replace the `# @MODULE_PATH@` comment in a copy with `mpath = "/absolute/path/to/opensips/modules/"`. Use `opensips -E -C -f /path/to/opensips.cfg` to check the config without starting the proxy.

## Coverage

| Test | Assertions |
| --- | --- |
| Local OPTIONS | OpenSIPS returns 200, or 483 when Max-Forwards is zero, with no SIPp UAS. |
| INVITE dialog | UAS receives INVITE, ACK, and BYE. UAC receives 180 and the two 200 replies, allowing an optional 100. Assertions cover Via insertion and removal, Max-Forwards, Record-Route, Route consumption, Call-ID, To-tag, Contact, and CSeq. |
| Forwarded MESSAGE | UAS receives the custom header and text payload. The UAC receives the UAS's delayed 480 with its reply header, or a proxy-generated 408 when the UAS receives the request and suppresses its reply. |

## Add cases

- Use the `sip_lab` fixture. For a UAC-only case, call `run_uac(scenario)`. For a proxy case, call `start_uas(scenario)` before the UAC and `finish_uas(process)` afterward. Use `received("uas")` and `received("uac")` for wire-message assertions.
- Use `request_scenario` for a standalone request with a selectable method, loopback Request-URI, headers, and ASCII body. Use `response_scenario` for a final response with a configurable code, reason, headers, and delay. Set `status=None` to consume a request without replying. Use SIPp XML for dialogs, retransmission patterns, and scenarios with several steps.
- Supply `--opensips-config=/path/to/test.cfg` to run your own trusted DSL. For per-run ports, use the bundled config's loopback ports 5060 and 5064, or use `@PROXY_PORT@` and `@UAS_PORT@` in a template. Put `# @MODULE_PATH@` on its own line if the config should use the directory from `--opensips-modules`. The rendered config runs from the case directory. Use absolute paths for any included files. The bundled tests still expect the behaviors in the table. Add cases for other DSL behavior, such as registrar or dispatcher logic.

The sample DSL and capture filter are loopback-only. Use synthetic SIP messages and trusted scenario/config files. The test logs and PCAPs can contain the full messages. Keep them local and remove them when no longer needed.

## References

- [OpenSIPS 3.3 documentation](https://opensips.org/Documentation/Manual-3-3)
- [OpenSIPS source and build instructions](https://github.com/OpenSIPS/opensips/tree/3.3)
- [SIPp 3.7.3 release](https://github.com/SIPp/sipp/releases/tag/v3.7.3)
- [SIPp scenario keywords](https://sipp.readthedocs.io/en/latest/scenarios/keywords.html)
- [pytest 8.4.2](https://pypi.org/project/pytest/8.4.2/)

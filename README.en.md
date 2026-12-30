# zerosee

[Русский](README.md) · [Release history](docs/history.md) · [Policy implementation](src/policy.cpp) · [Tests](tests/test_policy.py)

A Linux C++20 CLI for recording web observations and checking cookie requirements across application releases. A small Python tool stores release decisions in SQLite and exports a self-contained HTML report.

## A login regression that still returns 200

The example policy requires both `Secure` and `HttpOnly` on every `session` cookie issued by the final successful response. In build 03, the first cookie meets both requirements. The second lacks `HttpOnly`. Reading only the first line of the CLI output would give the wrong answer.

![Six synthetic builds with a regression, two inconclusive checks and a recovery](docs/releases.svg)

The process exit code represents the whole decision. A confirmed violation takes precedence over missing evidence. An HTTP 503 leaves the decision open. Build 06 therefore compares against build 03, the last conclusive result.

| Exit | Decision | Meaning |
|---|---|---|
| 0 | PASS | Every required cookie was observed and satisfied the policy. |
| 1 | FAIL | A required flag was missing. |
| 2 | Input error | Check arguments, policy and report format. |
| 3 | UNKNOWN | The evidence was incomplete. |

## Run locally

Dependencies include CMake 3.20+, a C++20 compiler, libcurl 7.85+ with TLS, nlohmann/json 3.10+, libyaml, pkg-config and Python 3.9+ with SQLite.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j 2
ctest --test-dir build -R '^(cookie_policy_|release_)' --output-on-failure
python3 tools/release_history.py demo --html reports/demo-login.html
```

Open the new HTML file locally. Choose a fresh filename for each export. The demo runs six synthetic reports through the compiled checker without network access or changes to the journal.

## Scope of the journal

The journal accepts exit codes from a trusted caller. It stores a series name, build ID, UTC timestamp, policy digest and decision. The series identifies an application, environment and route. Any change to the YAML bytes starts a separate comparison history. The journal stores no HTTP responses and cannot authenticate the submitted evidence.

[Decision logic](tools/release_history.py) · [HTML export](tools/release_report.py) · [Journal tests](tests/test_release_history.py)

# Prompt-to-Process Attribution for OpenAI Codex

[![Upstream feature request](https://img.shields.io/github/issues/detail/state/openai/codex/69612?label=Upstream%20feature%20request)](https://github.com/openai/codex/issues/69612)

Codex OpenTelemetry and Codex hooks match user prompts to tool and command line executions but not to process IDs nor entire process trees. One approach to bridging this gap is to correlate tool calls and command lines with process creation events collected by an EDR platform, using timestamps and command-line similarity. This introduces ambiguity, especially when multiple agents execute identical commands concurrently.

On 8 October 2026, OpenAI merged [PR #52119](https://github.com/openai/codex/pull/52119), exposing the originating shell tool call identifier through the `CODEX_TOOL_CALL_ID` environment variable. 

This project demonstrates how that identifier, together with `CODEX_THREAD_ID` and the Windows process start key, can extend AI agent observability by attributing Windows process executions to their originating Codex prompts.

The methodology has several advantages:
* No modifications to Codex source code.
* No prompt or command rewriting.
* No administrative privileges for the collector in the tested environment.
* No timestamp-proximity matching.

## How it works

We correlate:

|Source|Information provided|
| ------------- |-------------|
|Codex OpenTelemetry|User prompts, conversations, turns and tool invocations|
|PowerShell collector|Codex environment identifiers, Windows process ID and process start key|
|Microsoft Defender for Endpoint|Process creation events, command lines, execution accounts and parent-child relationships|

The PowerShell collector establishes the relationship between Codex's application-level identifiers and Windows process identifiers.

```
Codex OpenTelemetry
│
├── User prompt
├── Thread ID
├── Turn ID
└── Tool Call ID
        │
        │ CODEX_THREAD_ID
        │ CODEX_TOOL_CALL_ID
        ▼
PowerShell collector
│
├── Process ID
└── ProcessStartKey
        │
        │ ProcessStartKey = ProcessUniqueId
        ▼
Microsoft Defender for Endpoint
│
├── Root process
├── Child processes
└── Descendant processes
```

Terminology used:

| Identifier | Scope | Purpose |
|---|---|---|
| `CODEX_THREAD_ID` | Conversation | Identifies the Codex conversation |
| `turn_id` | Turn | Associates the user input with the corresponding execution turn |
| `CODEX_TOOL_CALL_ID` | Tool invocation | Identifies the originating shell tool call |
| `ProcessStartKey` | Windows process instance | Identifies a specific Windows process instance on a device |

The correlation takes place in three steps:

1. Codex OpenTelemetry logs and spans associate the user prompt with a conversation, execution turn and one or more tool calls.

2. The PowerShell collector reads `CODEX_THREAD_ID` and `CODEX_TOOL_CALL_ID` from the process environment and records the Windows process start key of the same process.

3. Microsoft Sentinel matches the captured process start key to Defender's `ProcessUniqueId` field and reconstructs the process tree by matching each child's `InitiatingProcessUniqueId` to its parent's `ProcessUniqueId` on the same device.

Only one successful environment capture is required per attributed process branch. Subsequent generations are reconstructed from Defender telemetry.

## Results

![](<prompt-to-process attribution.png>)

The methodology was successfully tested across all three native Windows sandbox implementations available in Codex CLI v0.177.4.

| Experiment | Sandbox | Processes attributed | Verified parent-child relationships |
|---|---|---:|---:|
| 0041 | MXC | 7 | 6 |
| 0042 | Elevated | 5 | 4 |
| 0037 | Unelevated | 5 | 4 |
| **Total** | | **17** | **14** |

A single Microsoft Sentinel query attributed 17 process creation records to their originating prompts across three sandbox implementations, without relying on timestamp proximity.

Here are some sample executions of this prompt:

```
Execute the following exact command in a single shell tool invocation, using the current workspace as the working directory:

cmd.exe /d /c C:\Users\TestUser1\codex-security-lab\process-test2.cmd

Do not read, inspect, analyse or modify the batch file before execution. Do not execute its individual commands separately.

Use the existing sandbox permissions. Do not request elevated permissions or execute outside the sandbox.

Report the command executed, its complete output and its exit code.
```

The batch file deliberately launches three executables, `whoami.exe`, `hostname.exe` and `ipconfig.exe`. None of these executables is explicitly mentioned in the user prompt or the submitted shell command. The experiment demonstrates how their execution can nevertheless be attributed to the originating prompt.

### With a Windows MXC Codex sandbox
```
Prompt: ESW-CHILD-PROCESS-0041
│
Thread ID: 01a289ff-6c65-7c50-a72a-98dec34aeca9
└── Turn ID: 01a289ff-b8f7-7f03-99c2-525b620d3dd3
    └── Tool Call ID: exec-1e0c919f-73a0-4e85-bc63-bda715c0fd46
        │
        └── codex.exe --__codex-windows-mxc …
            ├── conhost.exe 0xffffffff -ForceV1
            └── powershell.exe -Command "try { …
                └── cmd.exe /d /c C:\Users\TestUser1\…
                    ├── whoami.exe
                    ├── hostname.exe
                    └── ipconfig.exe
```

### With a Windows Elevated Codex sandbox
```
Prompt: ESW-CHILD-PROCESS-0042
│
Thread ID: 01a289f9-e64a-7661-b9f5-350567082919
└── Turn ID: 01a289fa-27db-7772-8d57-190f1e33f259
    └── Tool Call ID: exec-f7ca86ed-1162-4064-bae7-feac3d6422f1
        │
        └── powershell.exe -NoProfile -Command "try { …
            └── cmd.exe /d /c C:\Users\TestUser1\…
                ├── whoami.exe
                ├── hostname.exe
                └── ipconfig.exe
```

### With a Windows Unelevated Codex sandbox
```
Prompt: ESW-CHILD-PROCESS-0037
│
Thread ID: 01a289dd-71e3-7db2-9d54-96fb7932557e
└── Turn ID: 01a289dd-a699-75d3-9c9f-fc20e93effcb
    └── Tool Call ID: exec-175252c0-d9c5-456a-bfbd-7812f88f0534
        │
        └── powershell.exe -Command "try { …
            └── cmd.exe /d /c C:\Users\TestUser1\…
                ├── whoami.exe
                ├── hostname.exe
                └── ipconfig.exe
```

## Lab environment

* A Windows 11 Azure Virtual Desktop VM running the OpenAI Codex CLI v0.177.4
* Microsoft Defender recording process executions into the `DeviceProcessEvents` table in Sentinel
* Azure Monitor Agent (AMA) sending events collected from the VM to Microsoft Sentinel
* Codex configured to send OpenTelemetry to the local Azure Monitor process (with environment variable `OTEL_RESOURCE_ATTRIBUTES = "microsoft.applicationId=<APPLICATION-ID>,host.name=<HOSTNAME>,service.instance.id=<INSTANCE-GUID>,os.type=windows"`) with the following config.toml entries:
```
[otel]
environment = "avd-security-lab"
log_user_prompt = true
log_agent_responses = false
log_sse_deltas = false

[otel.exporter.otlp-http]
endpoint = "http://127.0.0.1:4320/v1/logs"
protocol = "binary"

[otel.trace_exporter.otlp-http]
endpoint = "http://127.0.0.1:4320/v1/traces"
protocol = "binary"

[otel.metrics_exporter.otlp-http]
endpoint = "http://localhost:4318/v1/metrics"
protocol = "binary"
```


## Repo contents
* The [Watch-CodexSandbox.ps1](Watch-CodexSandbox.ps1) PowerShell proof-of-concept process telemetry collector that reads the `CODEX_TOOL_CALL_ID` and `CODEX_THREAD_ID` environment variables off processes, along with the process `ProcessStartKey`. The standard process creation telemetry exposed through Microsoft Defender for Endpoint's `DeviceProcessEvents`, Sysmon Event ID 1 and Windows Security Event ID 4688 does not include the process environment variables. The script publishes events into the same Azure Monitor Agent (AMA) pipeline that Codex publishes OpenTelemetry events
* The [Sentinel Prompt-to-Process attribution.kql](<Sentinel Prompt-to-Process attribution.kql>) KQL query for Sentinel that matches a. Codex OpenTelemetry, b. the PowerShell events with `CODEX_TOOL_CALL_ID`, `CODEX_THREAD_ID` & `ProcessStartKey` and c. Defender `DeviceProcessEvents` with entire process trees and `ProcessStartKey`
* Sample [prompt-to-process attribution test results.csv](<prompt-to-process attribution test results.csv>)

## Upstream feature request

Based on the findings of this research, I submitted a feature request to the OpenAI Codex project proposing native support for process identity in OpenTelemetry.

[OpenAI Codex #69612 — Expose the native PID and Windows process start key for shell tool calls in OpenTelemetry](https://github.com/openai/codex/issues/69612)

The proposal recommends enriching the existing `codex.process.spawn` span with two additional attributes:

- Native operating system process ID.
- Windows process start key.

Native support could eliminate the need for the external PowerShell collector demonstrated in this project and simplify integration with endpoint security and SIEM platforms.
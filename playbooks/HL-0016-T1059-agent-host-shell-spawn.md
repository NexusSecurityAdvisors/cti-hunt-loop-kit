# Playbook HL-0016 — AI Agent Host Spawns a Command Shell

| Field | Value |
|---|---|
| Hypothesis ID | HL-0016 |
| ATT&CK | **T1059** Command and Scripting Interpreter · **T1059.001** PowerShell · **T1059.003** Windows Command Shell |
| ATLAS | **AML.T0053** AI Agent Tool Invocation (verify against current ATLAS release) · **AML.T0086** Exfiltration via AI Agent Tool Invocation |
| OWASP LLM Top 10 | **LLM06** Excessive Agency · **LLM05** Improper Output Handling |
| Tactic(s) | Execution, Discovery, Exfiltration |
| NIST CSF 2.0 | DE.CM, PR.PS |
| Platforms | Windows endpoints with Claude Desktop, Cursor, VS Code or Node-based MCP servers (Defender XDR, Sysmon EID 1, Security EID 4688) |
| Difficulty | Intermediate — developer tooling creates real noise; the value comes from parent-child context and the egress pivot |
| Queries | [Sigma](../queries/sigma/hl-0016_agent_host_shell_spawn.yml) · [KQL](../queries/kql/hl-0016_agent_host_shell_spawn.kql) · [SPL](../queries/spl/hl-0016_agent_host_shell_spawn.spl) |

---

## 1. Intelligence basis

An AI agent acts through tools. When a tool is a shell, or an MCP server wraps one, the agent's model output becomes a command line on the host. Prompt injection in a document, web page or issue can steer the model into running commands the user never asked for. The hunt does not depend on proving injection: it looks for the behaviour that injection needs, which is an agent host process starting a command interpreter and then reaching out.

Normal developer work does the same thing. `npm run build`, linters and test runners started from an IDE are routine. The hypothesis is therefore about **what** is run and **who started it**, not that a shell appeared.

## 2. Hypothesis

> If an AI agent or MCP server has been used to run unintended commands, we expect to see **`cmd.exe`, `powershell.exe`, `pwsh.exe` or `bash.exe` processes whose parent is `node.exe` or `claude.exe`**, running discovery commands (`whoami`, `ipconfig`, `net`, recursive file searches for `.env`, `.aws`, `.ssh`), followed by **outbound connections from the same parent process** to hosts outside your normal developer destinations, within the last 14–30 days.

**Refuted if:** every agent-host shell is a documented build, lint or test command in an approved repository, and no agent-host process has outbound connections outside the approved destination list.

## 3. Data sources

| Source | Event / table | Key fields |
|---|---|---|
| Defender XDR | `DeviceProcessEvents`, `DeviceNetworkEvents` | `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessFolderPath`, `RemoteIP`, `RemoteUrl` |
| Sysmon | EID 1 (ProcessCreate), EID 3 (NetworkConnect) | `Image`, `CommandLine`, `ParentImage`, `DestinationIp`, `DestinationHostname` |
| Windows Security | EID 4688 | `New_Process_Name`, `Process_Command_Line`, `Creator_Process_Name` (command-line auditing required) |

**Pre-check:** confirm process creation logs include command lines. Without them, the shell-spawn half cannot be evaluated.

## 4. Hunt steps

1. **Run Query 1** (shell children of agent hosts). Results are stacked by device, account, parent and child, rarest first.
2. **Read the command lines.** `whoami /all`, `ipconfig /all`, recursive searches for secrets, and encoded commands are high-interest. `npm run build` and `pnpm test` from a known repository are low-interest.
3. **Check the working directory and parent folder.** An agent host running from `AppData\Roaming` or a temp path, or a parent with an unexpected folder, is a stronger lead than a parent in your managed tooling path.
4. **Run Query 2** (egress from the same agent-host processes) for each device from step 1. Compare the destinations with your allow list.
5. **Check for secret access.** Use HL-0017 for the same device and time window, and look for reads of `.env`, `.aws\credentials` and SSH keys.
6. **Confirm the user and the session.** Was the developer using the agent on that task at that time? Pull the agent session transcript if your platform keeps one.
7. **Classify** each device: expected developer activity, agent misuse (prompt injection or unsafe tool use), unapproved MCP server (HL-0015), or malware using a legitimate parent.

## 5. Known benign sources (tune, don't ignore)

| Source | How to recognize |
|---|---|
| Repository build, lint and test commands | Command matches the repository's `package.json` scripts; working directory inside an approved repo |
| Approved MCP servers that shell out to approved tools | Child command matches the server's documented behaviour; server on the allow list |
| IDE-run terminal tasks | Parent is the IDE, not the agent host; no network egress beyond package registries |

Exclude by **parent binary + command pattern + repository path**. Do not exclude `node.exe` as a parent: it is the most common agent host and the most common attacker-chosen one.

## 6. Triage questions

- Which parent started the shell: the developer's IDE, an approved MCP server, or an unknown `node.exe`?
- Did the command enumerate identity, network or secret locations?
- Did the same parent connect to a host that is not a package registry, a model API or a code host you use?
- Was an untrusted document, web page or issue open in the agent session at that time?
- What credentials were on that host, and could the agent process read them?

## 7. Operationalize

- Promote Sigma to an alert only for shell children of agent hosts that run discovery commands or encoded PowerShell; keep the broader rule as a hunt.
- Constrain agent tool use: require approval for shell tools, restrict working directories, and run agents with least-privilege OS accounts where possible.
- Add egress controls for agent host processes (allow list by destination, not by process name alone).
- Map each finding to **NIST AI RMF** GOVERN and MANAGE functions and to **NIST CSF 2.0 DE.CM** for continuous monitoring of the agent host.

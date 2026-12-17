# Playbook HL-0022 — Remote Access and Lateral Movement Through the OT Jump Host

| Field | Value |
|---|---|
| Hypothesis ID | HL-0022 |
| ATT&CK (Enterprise) | **T1219** Remote Access Software · **T1021.001** Remote Desktop Protocol · **T1570** Lateral Tool Transfer |
| ATT&CK (ICS) | **T0822** External Remote Services (Initial Access) · **T0886** Remote Services (Initial Access, Lateral Movement) · **T0867** Lateral Tool Transfer (Lateral Movement). IDs and tactics checked against attack.mitre.org, 2026-12-17 |
| Tactic(s) | Command and Control, Lateral Movement (Enterprise) · Initial Access, Lateral Movement (ICS) |
| NIST CSF 2.0 | DE.CM, PR.AA |
| Platforms | Windows jump host (Defender XDR, Sysmon EID 1, Security EID 4688); OT-adjacent HMI and engineering workstations are often unlogged, see section 3 |
| Difficulty | Intermediate: a vendor session and an attacker's remote-access tool look almost identical on the wire. The change record and the tool's original filename separate them |
| Queries | [Sigma](../queries/sigma/hl-0022_jump_host_remote_access_ot.yml) · [KQL](../queries/kql/hl-0022_jump_host_remote_access_ot.kql) · [SPL](../queries/spl/hl-0022_jump_host_remote_access_ot.spl) |

---

## 1. Intelligence basis

In most aerospace-supplier and critical-infrastructure environments, the jump host is the only approved path into the OT-adjacent segment. That makes it a high-value target. Attackers who reach it do not need to exploit the OT network. They log in through the jump host with a valid session or a remote-access tool that already has a foothold, and the controls engineer's workflow carries them across.

Remote-access products are common in legitimate OT support. Vendors use them for maintenance, and they are the usual tool for ransomware operators, who install them because they are signed, allowed by most egress rules, and easy to rename. This hunt looks for a remote-access binary or an RDP session into OT-adjacent space that falls outside an approved change, on the one host that should show that pattern least.

## 2. Hypothesis

> If an adversary is using the OT jump host to reach the OT-adjacent segment, we expect to see **a remote-access tool or `mstsc.exe`** running on the jump host **with no matching change record**, often launched **after a tool transfer** from an unapproved host (`curl.exe` writing to `ProgramData`), with RDP to an OT-adjacent address **outside the approved maintenance window**.

**Refuted if:** every remote-access session on the jump host is a documented vendor session under a change ticket, every OT-bound RDP falls in an approved window with a named operator, and no tool arrived on the host from outside the approved software source.

## 3. Data sources

| Source | Event / table | Key fields |
|---|---|---|
| Defender XDR | `DeviceProcessEvents` | `FileName`, `ProcessVersionInfoOriginalFileName`, `ProcessCommandLine`, `InitiatingProcessFileName` |
| Sysmon | EID 1 | `Image`, `OriginalFileName`, `CommandLine`, `ParentImage`, `User` |
| Windows Security | EID 4688 | `New_Process_Name`, `Process_Command_Line`, `Creator_Process_Name` |
| Network (optional) | Firewall or NetFlow for TCP 3389, 5900, 7070 from the jump host to the OT range | Source, destination, port |

**Pre-check (data gap):** confirm that the jump host logs process creation with command lines. Then check whether the OT-adjacent segment itself logs anything. Most OT HMIs and engineering workstations don't record RDP logons, and vendor-side session logs usually sit with the vendor. If the OT side is unlogged, record that as a **data-gap outcome** on the hunt report: the jump host is your only visibility into that path, and the report should say so. Do not report the segment as clean.

## 4. Hunt steps

1. **Run the query.** Rows are sorted by hit count, rarest first. Start with tool transfers and renamed remote-access binaries.
2. **Check the binary.** Compare `ProcessVersionInfoOriginalFileName` with `FileName`. A file named `rdsvc.exe` that reports `AnyDesk.exe` is a renamed remote-access tool, and that's a finding, not a benign vendor session.
3. **Trace the transfer.** Find the `curl`, `bitsadmin`, or browser process that wrote the binary, and where it came from. Any source outside your software repository or vendor list is an incident lead.
4. **Match the session to a change.** For each RDP or remote-tool session, find the change record and confirm the time window, the named operator and the target. An RDP session to the OT range with no change, or outside its window, is a finding.
5. **Check the OT side.** Where OT-adjacent logging exists (historian, SCADA or HMI event logs), pull the same window. Where it doesn't, record the gap.
6. **Check persistence on the jump host.** Search for services, scheduled tasks and run keys that start the remote-access tool (HL-0003, HL-0004). A tool that starts at boot is a persistent foothold.
7. **Classify** each hit: sanctioned vendor session, controls-engineer RDP in window, or unauthorised access. Escalate unauthorised access immediately, because the OT process owner needs to know before anyone touches the HMI.

## 5. Known benign sources (tune, don't ignore)

| Source | How to recognize |
|---|---|
| Vendor maintenance through an approved remote-access product | Original filename and install path match the approved product; change ticket in the window; named vendor account |
| Controls engineer RDP to the OT HMI during maintenance | Named engineer; change ticket; window matches; target is the HMI the ticket names |
| Remote-access tool installed by IT on a jump host for patching | Installed from the managed software repository; signed by the approved vendor; appears in the software inventory |

Exclude by **account + original filename + change ticket + target address**. Do not exclude `mstsc.exe` or the remote-access product as a binary. Attackers run both.

## 6. Triage questions

- Was there a change for this session? Does it name this operator, this target and this window?
- Where did the remote-access binary come from? Is that source on the approved software list?
- Does the binary's original filename match the name it runs under?
- What else did the jump host connect to in the same hour, and did any of those connections reach the OT range?
- If the OT side is unlogged, what can be checked from the process owner's side without touching the HMI?

## 7. Operationalize

- Promote the Sigma rule to an alert for remote-access tools and out-of-window OT RDP on the jump host, and route it to the OT process owner as well as the SOC.
- Enforce application allowlisting on the jump host, so a remote-access binary has to be approved to run at all.
- Block the jump host from reaching the internet for tool downloads. Tool transfer should go through the software repository only.
- Record the OT logging gap in the risk register. Mapped to **NIST CSF 2.0 DE.CM** (continuous monitoring) and **PR.AA** (access control), it is a documented residual risk until the OT segment is logged.
- Re-check the ICS technique IDs at each ATT&CK ICS release before using them in a client report.

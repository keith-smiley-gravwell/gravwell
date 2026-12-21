# Gravwell Windows Ingester

The Gravwell Windows ingester runs as a single Windows service
(`GravwellWindows`) and collects:

- **Windows Event Log channels** (`[EventChannel]`). This replaces the
  Windows Events ingester.
- **Files** (`[Follower]`), including `.evtx` files. This replaces the
  Windows File Follow ingester.
- **ETW (Event Tracing for Windows) real-time sessions** (`[ETW]`). Every
  ETW event is rendered as human-readable JSON.

| | |
|---|---|
| Binary | `C:\Program Files\gravwell\windows\gravwell_windows.exe` |
| Config | `C:\ProgramData\gravwell\windows\windows.cfg` (overlays in `windows.conf.d\*.conf`) |
| Event log bookmark | `C:\ProgramData\gravwell\windows\bookmark` |
| File follower state | `C:\ProgramData\gravwell\windows\file_follow.state` |
| Permissions | `C:\ProgramData\gravwell` and everything below it: SYSTEM and Administrators only, owned by Administrators. Set by the installer and re-applied each time the service starts. This covers every Gravwell ingester sharing that directory, so any that run as a non-administrator account lose access. |
| Service log | Windows Application log, source `GravwellWindows`. Every line that passes `Log-Level` is written: errors and warnings with their event types, info as event ID 1 and debug as event ID 2. |

See [windows.cfg](windows.cfg) for an annotated example.

`Ignore-Timestamps` in `[Global]` applies to `[EventChannel]` and `[ETW]`
sections only. `[Follower]` sections use their own `Ignore-Timestamps`.

## Migrating from the legacy ingesters

Installing the MSI:

1. Stops the `GravwellEvents` and `GravwellFileFollower` services.
2. Runs `gravwell_windows.exe -migrate-config`. This merges
   `ProgramData\gravwell\eventlog\config.cfg` and
   `ProgramData\gravwell\filefollow\file_follow.cfg` into `windows.cfg`. It
   also copies the event log bookmark and the file follower state, so nothing
   is re-ingested.
3. Removes both legacy products.

Merge rules:

- **`[Global]` and `[Attach]`** are merged key by key. When a key conflicts,
  the Windows Events value wins and a warning is printed.
- **`Ingester-UUID`** is dropped. The unified ingester generates a new
  identity.
- **Name collisions:** a File Follow section whose name collides with a Windows
  Events section of the same type gets a `-filefollow` suffix. For
  preprocessors, the references to it are rewritten.

Migration does nothing if `windows.cfg` already exists. You can run it by hand:

```bat
gravwell_windows.exe -migrate-config
```

## ETW

Each `[ETW "name"]` section is one real-time session named `Gravwell-<name>`
(`GravwellDebug-<name>` when run interactively with `-v`, so a debug run never
stops the service's sessions).

| Parameter | Description |
|---|---|
| `Tag-Name` | Tag for the session's events. |
| `Provider` | Registered provider name or `{GUID}`, repeatable. TraceLogging providers must be given by GUID. A section needs `Provider`, `Provider-XML` or both. |
| `Provider-XML` | Path to an instrumentation manifest (`<instrumentationManifest>` XML, as used by mc.exe and published by projects such as etw-providers-docs), repeatable. Relative paths are resolved against the directory of the main config file, including in `windows.conf.d` overlays. Every provider in the file is enabled by its GUID. With a single provider, keyword names and `Event-ID` event symbols (e.g. `ProcessStart`) are resolved from the file at startup, so the provider need not be registered on the host. Events are still decoded with the host's registered schema. |
| `Level` | `critical`, `error`, `warning`, `information`, `verbose` (default) or `0`-`255`. |
| `Match-Any-Keyword` / `Match-All-Keyword` | Numeric masks or manifest keyword names, repeatable. Names require a single provider. If unset, any-keyword defaults to all keywords. |
| `Event-ID` | IDs to accept, e.g. `1`, `1-10`, `4688,4689`, or event symbols when the only provider comes from `Provider-XML`. At most 64; filtered by ETW in the kernel. |
| `Buffer-Size-KB` | Session buffer size in KB (4-16384, default 64). Larger buffers only absorb bursts. Lost-event counters are logged every minute when they grow, with the likely cause: ingest too slow (check the indexer and `Rate-Limit`) or more events than can be decoded (narrow `Level`, keywords or `Event-ID`). |
| `Preprocessor` | Preprocessors to apply. |

Sessions that fail to start, or are stopped externally, are retried every 30
seconds.

ETW is real time only: there is no bookmark or reachback. Security auditing
events cannot be enabled on a private session, so collect them with
`[EventChannel]` and `Channel=Security`.

### JSON format

An illustrative ProcessStart event:

```json
{"Timestamp":"2026-11-24T12:00:00.1234567Z",
 "Provider":{"Name":"Microsoft-Windows-Kernel-Process","GUID":"{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}"},
 "EventID":1,"Version":3,"Level":"Information","LevelValue":4,
 "Task":"ProcessStart","TaskValue":1,"Opcode":"Start","OpcodeValue":1,
 "Keywords":["WINEVENT_KEYWORD_PROCESS"],"KeywordsMask":"0x8000000000000010",
 "Channel":"Microsoft-Windows-Kernel-Process/Analytic",
 "ProcessID":4,"ThreadID":120,"ProcessorNumber":2,"DecodingSource":"Manifest",
 "Message":"Process 4242 started at time ...",
 "EventData":{"ProcessID":4242,"CreateTime":"2026-11-24T12:00:00.1200000Z",
              "ParentProcessID":1000,"SessionID":1,"ImageName":"\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe"}}
```

How values are rendered:

| Value | Rendered as |
|---|---|
| Integers | JSON numbers, unless the schema asks for hex (`"0x..."`) |
| Pointers | `"0x..."` |
| Booleans | `true` / `false` |
| GUIDs | Braced strings |
| FILETIME and SYSTEMTIME | RFC 3339 strings |
| SIDs | `{"SID":"S-1-5-18","Account":"NT AUTHORITY\\SYSTEM"}` |
| Value maps | Names |
| Bitmaps | Arrays of names |
| Structures | Nested objects |
| Arrays | JSON arrays |

If an event has no schema (WPP, or an unregistered MOF provider), it still has
the header fields. It also gets `DecodingError` and the base64 `RawUserData`.

### Sensitive providers

`Microsoft-Windows-Threat-Intelligence` requires the ingester to run as an
antimalware protected process light. See
[THREAT_INTELLIGENCE.md](THREAT_INTELLIGENCE.md).

## Building

```bat
REM gravwell.ico (a real ICO, it is also embedded as the exe icon) must be present in this directory
build.bat
REM or, for Windows on ARM: gravwell_windows_<version>_arm64.msi
build.bat arm64
```

The Go code builds on any platform with
`GOOS=windows GOARCH=amd64 go build ./ingesters/windows` (or `GOARCH=arm64`).
ETW support needs 64-bit Windows, so amd64 and arm64 are the supported builds.

## winget

After the x64 and arm64 MSIs are uploaded to `update.gravwell.io`, run the
**winget** GitHub workflow with the version. It downloads both MSIs, generates the manifests with
[winget.ps1](winget.ps1), and uploads them as a build artifact. Tick
**submit** to open a pull request against `microsoft/winget-pkgs`; this needs
a `WINGET_TOKEN` secret, a GitHub token with `public_repo` scope.

To test a winget install of the MSIs from `build.bat` before uploading them, run
[winget-local-test.ps1](winget-local-test.ps1) from an elevated PowerShell in
this directory. It serves the MSIs on `http://localhost:8731`, generates and
validates manifests for them, enables winget's `LocalManifestFiles` setting,
and runs `winget install --manifest`. `-Override "/qn CONFIG_..."` passes
installer settings, `-Uninstall` also tests removal, `-Arch x64` or `-Arch arm64` tests one
architecture only, and `-Url`/`-Arm64Url`
test MSIs that are already uploaded. It turns `LocalManifestFiles` back off
afterwards if it was off before.

A silent winget install writes the default config, so pass the real settings:

```bat
winget install Gravwell.WindowsIngester --override "/qn CONFIG_INGEST_SECRET=<secret> CONFIG_CLEARTEXT_BACKEND_TARGET=<indexer>:4023"
```

The installer's configuration pages set these properties, which can also
be passed to `msiexec`. Checkboxes are on when set to `Checked` and off when set
to `""`. They only apply to a new install with no existing or legacy config.

| Property | Default | `windows.cfg` setting |
|---|---|---|
| `CONFIG_INGEST_SECRET` | `IngestSecrets` | `Ingest-Secret` |
| `CONFIG_CLEARTEXT_BACKEND_TARGET` | `127.0.1.1:4023` | `Cleartext-Backend-Target`, comma separated |
| `CONFIG_ENCRYPTED_BACKEND_TARGET` | | `Encrypted-Backend-Target`, comma separated |
| `CONFIG_INSECURE_SKIP_TLS_VERIFY` | off | `Insecure-Skip-TLS-Verify` |
| `CONFIG_CONNECTION_TIMEOUT` | `0` | `Connection-Timeout` |
| `CONFIG_LOG_LEVEL` | `INFO` | `Log-Level` |
| `CONFIG_ENABLE_CACHE`, `CONFIG_MAX_INGEST_CACHE` | off, `1024` | `Ingest-Cache-Path`, `Max-Ingest-Cache` |
| `CONFIG_ENABLE_<CHANNEL>` for `SYSTEM`, `APPLICATION`, `SECURITY`, `SETUP` | on | `[EventChannel]` for that channel |
| `CONFIG_ENABLE_FORWARDED`, `CONFIG_ENABLE_SYSMON` | off | `[EventChannel "forwarded events"]`, `[EventChannel "sysmon"]` |
| `CONFIG_<CHANNEL>_TAG_NAME` for each channel above | `windows`, Sysmon `sysmon` | that channel's `Tag-Name` |
| `CONFIG_ENABLE_ETW` | off | `[ETW "installer"]` |
| `CONFIG_ETW_PROVIDERS` | `Microsoft-Windows-Kernel-Process` | its `Provider`, comma separated |
| `CONFIG_ETW_TAG_NAME`, `CONFIG_ETW_LEVEL` | `etw`, `information` | its `Tag-Name`, `Level` |
| `CONFIG_ETW_KEYWORDS` | `0x10` | its `Match-Any-Keyword`, comma separated |
| `CONFIG_ETW_EVENT_IDS` | | its `Event-ID` |
| `CONFIG_ENABLE_FOLLOWER` | off | `[Follower "installer"]` |
| `CONFIG_WATCHED_DIRECTORY`, `CONFIG_FILE_FILTER`, `CONFIG_TAG_NAME` | | its `Base-Directory`, `File-Filter`, `Tag-Name` |
| `CONFIG_ASSUME_LOCAL_TIMEZONE` | on | its `Assume-Local-Timezone` |
| `CONFIG_MAX_FILES_WATCHED` | `64` | `Max-Files-Watched` |

Anything else (more ETW sessions, other channels, filters) goes in a file in
`C:\ProgramData\gravwell\windows\windows.conf.d` or an edited `windows.cfg`.

## Command line

| Flag | Description |
|---|---|
| `-v` | Run interactively and log to stdout. |
| `-config-file-override <path>` | Use another config file. Overlays from `windows.conf.d` are not loaded when this is set. |
| `-dump-state` | Print the file follower state and exit. |
| `-migrate-config` | Merge the legacy configs and exit. |
| `-install-elam <driver>`, `-set-protected` | Used by PPL-capable installers. |
| `-secure-programdata` | Restrict `C:\ProgramData\gravwell` and everything in it to SYSTEM and Administrators, then exit. Run by the installer. |

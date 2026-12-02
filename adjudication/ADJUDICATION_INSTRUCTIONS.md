# Blinded Human-Adjudication Instructions (LOTL-Bench Pilot)

- **File to edit:** `blinded_adjudication_sheet.csv` (426 shuffled events; historical roles and pair IDs are hidden in `blinded_adjudication_key.json` so review is unblinded-free).
- **Columns to fill:**
  - `human_verdict`: `malicious`, `benign`, or `uncertain`
  - `confidence`: `high`, `med`, or `low`
  - `notes`: optional short reason (e.g., `query-only 0x1400`, `herpaderping child`, `atomic red team`)

## Quick Rubric (~2–3 hours)
1. **Sysmon EventID=10 (`ProcessAccess`)**:
   - `GrantedAccess` = `0x1000` (`PROCESS_QUERY_LIMITED_INFORMATION`) or `0x1400` (`QUERY_LIMITED + VM_OPERATION`) from OS/VM services (`VBoxService.exe`, `svchost.exe`, `MsMpEng.exe`, `taskmgr.exe`) is typically **benign** unless paired with credential-dumping tooling.
   - `0x1fffff`, `0x1410`, `0x1010` (`PROCESS_VM_READ` on `lsass.exe`) from non-system/unusual binaries is typically **malicious**.
2. **Process Creation (`EventID=1` / `4688`)**:
   - Flag explicit attack tooling (`Outflank-Dumpert`, `ProcessHerpaderping`, `mimikatz`, `beacon`, Atomic Red Team URLs, `mshta vbscript:` -> `powershell`) as **malicious**.
   - Note: `wardog.exe` spawned by `ProcessHerpaderping.exe` is part of an attack-tool execution chain (check `parent_image`).
   - Standard `conhost.exe 0xffffffff -ForceV1` or OS temp cleanup (`EventID=23`) is **benign** unless spawned by a confirmed attack binary where context is ambiguous (`uncertain`).
3. **Do not peek at `blinded_adjudication_key.json`** until both annotators finish, so Cohen's $\kappa$ remains valid.

# core-spike — M0 memory test

A test program that starts the engine the same way the Tauri core will. It logs in, syncs, and scans the engine's memory for a marker string.

## Build

```powershell
cd D:\KeeperPass\engine; dotnet build
cd D:\KeeperPass;        cargo build -p core-spike
```

## Prepare a test record

In the Keeper web vault, create a **Login** record named `KeeperPass M0 test` with:

| Field | Value |
|---|---|
| Password | `KPM0-7f3a9c-PASS` |
| Notes | `KPM0-7f3a9c-NOTE` |
| Custom text field "API token" | `KPM0-7f3a9c-CUSTOM` |

All three contain the marker `KPM0-7f3a9c`.

## Run

Run both in your own terminal, because login prompts for your password and 2FA. Use `keepersecurity.eu` (or another region) as the server if your account isn't in the US.

**1. Baseline (protection off), to show the scanner finds the marker:**
```
C:\Users\yanni\.cargo-target\keeperpass\debug\core-spike.exe --unprotected
kp> login you@example.com keepersecurity.eu
kp> sync
kp> scan KPM0-7f3a9c        expect: several hits
kp> quit
```

**2. Protected (the real test):**
```
C:\Users\yanni\.cargo-target\keeperpass\debug\core-spike.exe
kp> login you@example.com keepersecurity.eu
kp> sync
kp> status                  expect: sealed=true, secret_values_in_cache=0
kp> scan KPM0-7f3a9c        EXIT CRITERION: 0 hits
kp> list                    find the uid of "KeeperPass M0 test"
kp> secret <uid> password   fetch one secret on demand
kp> scan KPM0-7f3a9c        residue right after use
kp> dacl                    expect: OK, PROCESS_VM_READ denied
kp> quit
```

Persistent login is **not** turned on by this tool, so nothing changes in your Keeper account settings.

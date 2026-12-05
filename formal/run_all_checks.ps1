$ErrorActionPreference = 'Stop'

$TlaJar = Join-Path $PSScriptRoot "..\.tools\tla2tools.jar"
$TlaFile = Join-Path $PSScriptRoot "Protocol.tla"
$ControlsDir = Join-Path $PSScriptRoot "controls"
$CounterDir = Join-Path $PSScriptRoot "counterexamples"
$StatesDir = Join-Path $PSScriptRoot "states"

New-Item -ItemType Directory -Force -Path $ControlsDir, $CounterDir, $StatesDir | Out-Null

$AllMutations = @(
    "MUT_SENDER_ROLLBACK",
    "MUT_RECEIVER_ROLLBACK",
    "MUT_NO_TERMINAL_DISCARD",
    "MUT_NO_INBOX_UNIQUE",
    "MUT_EMIT_BEFORE_COMMIT",
    "MUT_CONSTRUCT_BEFORE_BURN",
    "MUT_VERIFY_BEFORE_RESERVE",
    "MUT_RECLAIM_INTERRUPTED_RES",
    "MUT_REUSE_CONSTRUCT_AUTH",
    "MUT_NONATOMIC_ALLOC",
    "MUT_CLONED_SENDER",
    "MUT_SINGLE_TX_SENDER",
    "MUT_LOST_BURN",
    "MUT_LOST_RESERVATION",
    "MUT_UNBOUNDED_RX_CRASHES"
)

function New-ControlCfg {
    param(
        [string]$Path,
        [string]$SpecName = "Spec",
        [int]$RVal = 2,
        [string]$SlotsSet = "{0}",
        [string]$PayloadsSet = '{"M1"}',
        [int]$MaxCrashes = 1,
        [bool]$ImportRetire = $false,
        [bool]$AdvInject = $true,
        [string[]]$EnabledMutations = @(),
        [string[]]$Invariants = @(),
        [string[]]$Properties = @()
    )
    $lines = @(
        "SPECIFICATION $SpecName",
        "",
        "CONSTANTS",
        '    EPOCHS = {"E1"}',
        "    DIRS = {0}",
        "    SLOTS = $SlotsSet",
        "    R = $RVal",
        "    PAYLOADS = $PayloadsSet",
        "    MAX_RX_CRASHES = $MaxCrashes",
        "    ENABLE_IMPORT_RETIRE = $(if ($ImportRetire) {'TRUE'} else {'FALSE'})",
        "    ENABLE_ADV_INJECT = $(if ($AdvInject) {'TRUE'} else {'FALSE'})"
    )
    foreach ($m in $AllMutations) {
        $val = if ($EnabledMutations -contains $m) { "TRUE" } else { "FALSE" }
        $lines += "    $m = $val"
    }
    if ($Invariants.Count -gt 0) {
        $lines += ""
        $lines += "INVARIANTS"
        foreach ($inv in $Invariants) { $lines += "    $inv" }
    }
    if ($Properties.Count -gt 0) {
        $lines += ""
        $lines += "PROPERTIES"
        foreach ($prop in $Properties) { $lines += "    $prop" }
    }
    [System.IO.File]::WriteAllText($Path, ($lines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-Tlc {
    param(
        [string]$Name,
        [string]$CfgPath,
        [bool]$ExpectPass,
        [string]$ExpectedErrorPattern = "",
        [string]$SaveTracePath = ""
    )
    $meta = Join-Path $StatesDir $Name
    if (Test-Path $meta) { Remove-Item -Recurse -Force $meta }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = & java -XX:+UseParallelGC -cp $TlaJar tlc2.TLC -deadlock -workers auto -metadir $meta -config $CfgPath $TlaFile 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prevPref
    $sw.Stop()
    $text = ($out | Out-String)

    $states = "-"
    $distinct = "-"
    $depth = "-"
    if ($text -match '(\d+)\s+states generated,\s+(\d+)\s+distinct states found') {
        $states = $Matches[1]
        $distinct = $Matches[2]
    }
    if ($text -match 'depth of the complete state graph search is (\d+)') {
        $depth = $Matches[1]
    } elseif ($text -match 'State (\d+):') {
        $mAll = [regex]::Matches($text, 'State (\d+):')
        if ($mAll.Count -gt 0) { $depth = "ce-len=" + $mAll[$mAll.Count - 1].Groups[1].Value }
    }

    $ok = $false
    $detail = ""
    if ($ExpectPass) {
        $ok = ($code -eq 0) -and ($text -match 'Model checking completed\. No error has been found\.')
        $detail = if ($ok) { "PASS (0 errors)" } else { "UNEXPECTED FAIL (exit=$code)" }
    } else {
        $hasErr = ($code -ne 0)
        $matchesPat = ($ExpectedErrorPattern -eq "") -or ($text -match $ExpectedErrorPattern)
        $ok = $hasErr -and $matchesPat
        if ($SaveTracePath -ne "") {
            Set-Content -Path $SaveTracePath -Value $text -Encoding UTF8
        }
        $detail = if ($ok) { "EXPECTED FAIL ($ExpectedErrorPattern)" } else { "ORACLE MISMATCH (exit=$code, pat=$ExpectedErrorPattern)" }
    }

    return [pscustomobject]@{
        Check    = $Name
        Result   = if ($ok) { "OK" } else { "BROKEN" }
        Detail   = $detail
        States   = $states
        Distinct = $distinct
        Depth    = $depth
        TimeSec  = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    }
}

$results = @()

Write-Output "=== BASELINE CONFIGURATIONS ==="
$baselines = @(
    @{ Name = "base_main_R2_2slots";   Cfg = (Join-Path $PSScriptRoot "Protocol.cfg") },
    @{ Name = "base_twodir_R2";        Cfg = (Join-Path $PSScriptRoot "Protocol_TwoDir.cfg") },
    @{ Name = "base_twoepoch_R1";      Cfg = (Join-Path $PSScriptRoot "Protocol_TwoEpoch.cfg") },
    @{ Name = "base_liveness_R1";      Cfg = (Join-Path $PSScriptRoot "Protocol_Liveness_R1.cfg") },
    @{ Name = "base_liveness_R2";      Cfg = (Join-Path $PSScriptRoot "Protocol_Liveness_R2.cfg") }
)
foreach ($b in $baselines) {
    $r = Invoke-Tlc -Name $b.Name -CfgPath $b.Cfg -ExpectPass $true
    $results += $r
    Write-Output ("{0,-34} {1,-6} {2,-36} distinct={3} depth={4} ({5}s)" -f $r.Check, $r.Result, $r.Detail, $r.Distinct, $r.Depth, $r.TimeSec)
}

Write-Output "`n=== NEGATIVE / ORACLE / REDUNDANCY CONTROLS (SPEC SECTION 9) ==="
$controls = @(
    @{
        Name = "01_sender_rollback"; Muts = @("MUT_SENDER_ROLLBACK"); R = 1; Adv = $false
        FailInvs = @("Inv_S1"); FailProps = @(); FailPat = "Inv_S1"
        KeepInvs = @(); KeepProps = @("Prop_S2")
    },
    @{
        Name = "02a_receiver_rollback_H1"; Muts = @("MUT_RECEIVER_ROLLBACK"); R = 2; Adv = $false
        FailInvs = @("Inv_H1"); FailProps = @(); FailPat = "Inv_H1"
        KeepInvs = @("Inv_S4", "Inv_S5a"); KeepProps = @()
    },
    @{
        Name = "02b_receiver_rollback_H2"; Muts = @("MUT_RECEIVER_ROLLBACK"); R = 2; Adv = $true
        FailInvs = @("Inv_H2"); FailProps = @(); FailPat = "Inv_H2"
        KeepInvs = @("Inv_S4", "Inv_S5a"); KeepProps = @()
    },
    @{
        Name = "03_no_terminal_discard"; Muts = @("MUT_NO_TERMINAL_DISCARD"); R = 2; Adv = $false
        FailInvs = @("Inv_H3"); FailProps = @(); FailPat = "Inv_H3"
        KeepInvs = @("Inv_S4", "Inv_H1", "Inv_S5a"); KeepProps = @()
    },
    @{
        Name = "04a_oracle_no_discard_no_uniq_S4"; Muts = @("MUT_NO_TERMINAL_DISCARD", "MUT_NO_INBOX_UNIQUE"); R = 2; Adv = $false
        FailInvs = @("Inv_S4"); FailProps = @(); FailPat = "Inv_S4"
        KeepInvs = @("Inv_S5a"); KeepProps = @()
    },
    @{
        Name = "04b_oracle_no_discard_no_uniq_H1"; Muts = @("MUT_NO_TERMINAL_DISCARD", "MUT_NO_INBOX_UNIQUE"); R = 2; Adv = $false
        FailInvs = @("Inv_H1"); FailProps = @(); FailPat = "Inv_H1"
        KeepInvs = @("Inv_S5a"); KeepProps = @()
    },
    @{
        Name = "05_redundancy_no_inbox_unique"; Muts = @("MUT_NO_INBOX_UNIQUE"); R = 2; Adv = $true
        FailInvs = @(); FailProps = @(); FailPat = ""
        KeepInvs = @("Inv_S1","Inv_S4","Inv_S5a","Inv_S6","Inv_H1","Inv_H2","Inv_H3"); KeepProps = @("Prop_S2","Prop_S3","Prop_S5b","Prop_S5c","Prop_S7","Prop_S8","Prop_S9")
    },
    @{
        Name = "06_emit_before_commit"; Muts = @("MUT_EMIT_BEFORE_COMMIT"); R = 1; Adv = $false
        FailInvs = @(); FailProps = @("Prop_S2"); FailPat = "Prop_S2|Action property|Temporal properties were violated"
        KeepInvs = @("Inv_S1"); KeepProps = @()
    },
    @{
        Name = "07_construct_before_burn"; Muts = @("MUT_CONSTRUCT_BEFORE_BURN"); R = 1; Adv = $false
        FailInvs = @("Inv_S1"); FailProps = @(); FailPat = "Inv_S1"
        KeepInvs = @(); KeepProps = @("Prop_S2")
    },
    @{
        Name = "08_verify_before_reserve"; Muts = @("MUT_VERIFY_BEFORE_RESERVE"); R = 1; Adv = $true
        FailInvs = @(); FailProps = @("Prop_S5c"); FailPat = "Prop_S5c|Action property|Temporal properties were violated"
        KeepInvs = @("Inv_S5a"); KeepProps = @()
    },
    @{
        Name = "09_reclaim_interrupted_res"; Muts = @("MUT_RECLAIM_INTERRUPTED_RES"); R = 2; Adv = $true; MaxCrashes = 1
        FailInvs = @(); FailProps = @("Prop_S5c"); FailPat = "Prop_S5c|Action property|Temporal properties were violated"
        KeepInvs = @("Inv_S5a"); KeepProps = @()
    },
    @{
        Name = "10_reuse_construct_auth"; Muts = @("MUT_REUSE_CONSTRUCT_AUTH"); R = 1; Adv = $false
        FailInvs = @("Inv_S1"); FailProps = @(); FailPat = "Inv_S1"
        KeepInvs = @(); KeepProps = @("Prop_S2")
    },
    @{
        Name = "11_nonatomic_alloc"; Muts = @("MUT_NONATOMIC_ALLOC"); R = 1; Adv = $false
        FailInvs = @("Inv_S1"); FailProps = @(); FailPat = "Inv_S1"
        KeepInvs = @(); KeepProps = @("Prop_S2")
    },
    @{
        Name = "12_cloned_sender"; Muts = @("MUT_CLONED_SENDER"); R = 1; Adv = $false
        FailInvs = @("Inv_S1"); FailProps = @(); FailPat = "Inv_S1"
        KeepInvs = @(); KeepProps = @("Prop_S3")
    },
    @{
        Name = "13_single_tx_sender"; Muts = @("MUT_SINGLE_TX_SENDER"); R = 1; Adv = $false
        FailInvs = @("Inv_S1"); FailProps = @(); FailPat = "Inv_S1"
        KeepInvs = @(); KeepProps = @("Prop_S2")
    },
    @{
        Name = "14_lost_burn"; Muts = @("MUT_LOST_BURN"); R = 1; Adv = $false
        FailInvs = @("Inv_S1"); FailProps = @(); FailPat = "Inv_S1"
        KeepInvs = @(); KeepProps = @("Prop_S2")
    },
    @{
        Name = "15_lost_reservation"; Muts = @("MUT_LOST_RESERVATION"); R = 1; Adv = $true
        FailInvs = @("Inv_H2"); FailProps = @(); FailPat = "Inv_H2"
        KeepInvs = @("Inv_S5a"); KeepProps = @()
    },
    @{
        Name = "16_unbounded_rx_crashes"; Muts = @("MUT_UNBOUNDED_RX_CRASHES"); R = 1; Adv = $false; SpecName = "FairSpec"
        FailInvs = @(); FailProps = @("Prop_LivenessNoLock"); FailPat = "Temporal properties were violated"
        KeepInvs = @("Inv_S1","Inv_S4","Inv_S5a","Inv_S6","Inv_H1","Inv_H2","Inv_H3"); KeepProps = @("Prop_S2","Prop_S3","Prop_S5b","Prop_S5c","Prop_S7","Prop_S8","Prop_S9")
    }
)

foreach ($c in $controls) {
    $specName = if ($c.ContainsKey("SpecName")) { $c.SpecName } else { "Spec" }
    $maxCrashes = if ($c.ContainsKey("MaxCrashes")) { $c.MaxCrashes } else { 1 }

    if ($c.FailInvs.Count -gt 0 -or $c.FailProps.Count -gt 0) {
        $failCfg = Join-Path $ControlsDir "$($c.Name)_fail.cfg"
        $traceFile = Join-Path $CounterDir "$($c.Name).txt"
        New-ControlCfg -Path $failCfg -SpecName $specName -RVal $c.R -MaxCrashes $maxCrashes -AdvInject $c.Adv `
            -EnabledMutations $c.Muts -Invariants $c.FailInvs -Properties $c.FailProps
        $rf = Invoke-Tlc -Name "$($c.Name)_FAIL" -CfgPath $failCfg -ExpectPass $false -ExpectedErrorPattern $c.FailPat -SaveTracePath $traceFile
        $results += $rf
        Write-Output ("{0,-38} {1,-6} {2,-42} distinct={3} depth={4} ({5}s)" -f $rf.Check, $rf.Result, $rf.Detail, $rf.Distinct, $rf.Depth, $rf.TimeSec)
    }

    if ($c.KeepInvs.Count -gt 0 -or $c.KeepProps.Count -gt 0) {
        $keepCfg = Join-Path $ControlsDir "$($c.Name)_keep.cfg"
        New-ControlCfg -Path $keepCfg -SpecName "Spec" -RVal $c.R -MaxCrashes $maxCrashes -AdvInject $c.Adv `
            -EnabledMutations $c.Muts -Invariants $c.KeepInvs -Properties $c.KeepProps
        $rk = Invoke-Tlc -Name "$($c.Name)_KEEP" -CfgPath $keepCfg -ExpectPass $true
        $results += $rk
        Write-Output ("{0,-38} {1,-6} {2,-42} distinct={3} depth={4} ({5}s)" -f $rk.Check, $rk.Result, $rk.Detail, $rk.Distinct, $rk.Depth, $rk.TimeSec)
    }
}

$broken = @($results | Where-Object { $_.Result -ne "OK" })
Write-Output "`n=== SUMMARY ==="
Write-Output "Total checks run: $($results.Count) | Passed as expected: $($results.Count - $broken.Count) | Broken: $($broken.Count)"
if ($broken.Count -gt 0) {
    Write-Output "BROKEN CHECKS:"
    $broken | Format-Table -AutoSize
    exit 1
}
exit 0

# build_windows.ps1 — Build NFC PM-Pro on Windows (CMake/Ninja if present, or
# direct MinGW-w64 gcc/windres fallback when ninja/mingw32-make isn't installed).
param(
    [string]$BuildDir = "build",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

try {
    $cmake = Get-Command cmake -ErrorAction SilentlyContinue
    $ninja = Get-Command ninja -ErrorAction SilentlyContinue
    $mingwMake = Get-Command mingw32-make -ErrorAction SilentlyContinue

    if ($cmake -and ($ninja -or $mingwMake)) {
        $gen = if ($ninja) { "Ninja" } else { "MinGW Makefiles" }
        Write-Host "==> Building with CMake ($gen) into $BuildDir..."
        & cmake -G $gen -S . -B $BuildDir
        if ($LASTEXITCODE -ne 0) { throw "CMake configure failed" }
        & cmake --build $BuildDir --parallel
        if ($LASTEXITCODE -ne 0) { throw "CMake build failed" }
    } else {
        $gccCmd = Get-Command gcc -ErrorAction SilentlyContinue
        if (-not $gccCmd) {
            throw "No C compiler (gcc) or Ninja/MinGW Make found in PATH."
        }
        $mingwBin = Split-Path -Parent $gccCmd.Source
        $mingwRoot = Split-Path -Parent $mingwBin
        $incDir = Join-Path $mingwRoot "include"
        $libDir = Join-Path $mingwRoot "lib"

        Write-Host "==> Building directly with MinGW-w64 ($($gccCmd.Source)) into $BuildDir..."
        $objDir = Join-Path $BuildDir "obj"
        New-Item -ItemType Directory -Force $objDir | Out-Null

        function Invoke-Step([string]$Desc, [string]$Exe, [string[]]$StepArgs) {
            Write-Host "  $Desc"
            & $Exe @StepArgs
            if ($LASTEXITCODE -ne 0) { throw "Failed: $Desc" }
        }

        # 1) Compile vendored hardnested static library
        $hn = "src/hardnested"
        $hnPlain = @(
            "$hn/cmdhfmfhard.c", "$hn/crapto1.c", "$hn/crypto1.c", "$hn/parity.c",
            "$hn/ui.c", "$hn/util.c", "$hn/util_posix.c",
            "$hn/hardnested/hardnested_bruteforce.c",
            "$hn/hardnested/hardnested_cpu_dispatch.c",
            "$hn/hardnested/tables.c"
        )
        $hnSimd = @(
            @{ Src = "$hn/hardnested/hardnested_bf_core_SSE2.c";       Flags = @("-mmmx","-msse2") },
            @{ Src = "$hn/hardnested/hardnested_bitarray_core_SSE2.c"; Flags = @("-mmmx","-msse2") },
            @{ Src = "$hn/hardnested/hardnested_bf_core_AVX.c";        Flags = @("-mmmx","-msse2","-mavx") },
            @{ Src = "$hn/hardnested/hardnested_bitarray_core_AVX.c";  Flags = @("-mmmx","-msse2","-mavx") },
            @{ Src = "$hn/hardnested/hardnested_bf_core_AVX2.c";       Flags = @("-mmmx","-msse2","-mavx","-mavx2") },
            @{ Src = "$hn/hardnested/hardnested_bitarray_core_AVX2.c"; Flags = @("-mmmx","-msse2","-mavx","-mavx2") },
            @{ Src = "$hn/hardnested/hardnested_bf_core_AVX512.c";     Flags = @("-mmmx","-msse2","-mavx","-mavx2","-mavx512f") },
            @{ Src = "$hn/hardnested/hardnested_bitarray_core_AVX512.c"; Flags = @("-mmmx","-msse2","-mavx","-mavx2","-mavx512f") }
        )

        $hnObjs = @()
        $hnBaseFlags = @("-std=c11", "-w", "-O2", "-DX86_SIMD", "-fno-asynchronous-unwind-tables",
                         "-I$hn", "-I$hn/hardnested", "-I$incDir")
        foreach ($s in $hnPlain) {
            $o = Join-Path $objDir ("hn_" + [IO.Path]::GetFileNameWithoutExtension($s) + "_" + ($hnObjs.Count) + ".o")
            if (-not (Test-Path $o) -or ((Get-Item $s).LastWriteTime -gt (Get-Item $o).LastWriteTime)) {
                Invoke-Step "[hardnested] $s" "gcc" ($hnBaseFlags + @("-c", $s, "-o", $o))
            }
            $hnObjs += $o
        }
        foreach ($item in $hnSimd) {
            $s = $item.Src
            $o = Join-Path $objDir ("hn_" + [IO.Path]::GetFileNameWithoutExtension($s) + ".o")
            if (-not (Test-Path $o) -or ((Get-Item $s).LastWriteTime -gt (Get-Item $o).LastWriteTime)) {
                Invoke-Step "[hardnested] $s" "gcc" ($hnBaseFlags + $item.Flags + @("-c", $s, "-o", $o))
            }
            $hnObjs += $o
        }
        $hnLib = Join-Path $objDir "libhardnested.a"
        if (Test-Path $hnLib) { Remove-Item -Force $hnLib }
        Invoke-Step "[archive] libhardnested.a" "gcc-ar" (@("rcs", $hnLib) + $hnObjs)

        # 2) Compile core sources (warning-free: -Wall -Wextra)
        $coreSrcs = @(
            "src/hidraw.c", "src/protocol.c", "src/furui.c", "src/session.c",
            "src/crypto1.c", "src/crack.c", "src/hardnested_glue.c",
            "src/nested.c", "src/dump.c", "src/ndef.c"
        )
        $coreObjs = @()
        $cFlags = @("-std=c11", "-Wall", "-Wextra", "-O2", "-Isrc", "-I$hn", "-I$hn/hardnested")
        foreach ($s in $coreSrcs) {
            $o = Join-Path $objDir ([IO.Path]::GetFileNameWithoutExtension($s) + ".o")
            Invoke-Step "[core] $s" "gcc" ($cFlags + @("-c", $s, "-o", $o))
            $coreObjs += $o
        }

        # 3) Compile Win32 manifest resource + GUI + CLI tools
        $resObj = Join-Path $objDir "pmpro_res.o"
        Invoke-Step "[rc] data/pmpro.rc" "windres" @("-I", "data", "data/pmpro.rc", "-O", "coff", "-o", $resObj)

        $ctrlObj = Join-Path $objDir "controller.o"
        Invoke-Step "[ctrl] src/controller.c" "gcc" ($cFlags + @("-c", "src/controller.c", "-o", $ctrlObj))

        $guiObj = Join-Path $objDir "app_win32.o"
        Invoke-Step "[gui] src/app_win32.c" "gcc" ($cFlags + @("-c", "src/app_win32.c", "-o", $guiObj))

        $linkCommon = @("-L$libDir", $hnLib, "-llzma", "-lpthread", "-lsetupapi", "-lhid")
        Invoke-Step "[link] pmpro.exe" "gcc" (@("-mwindows", "-O2", $guiObj, $ctrlObj, $resObj) + $coreObjs + $linkCommon +
            @("-lcomctl32", "-lcomdlg32", "-lgdi32", "-luser32", "-lshell32", "-o", (Join-Path $BuildDir "pmpro.exe")))

        $ctlObj = Join-Path $objDir "pmctl.o"
        Invoke-Step "[cli] src/pmctl.c" "gcc" ($cFlags + @("-c", "src/pmctl.c", "-o", $ctlObj))
        Invoke-Step "[link] pmctl.exe" "gcc" (@("-O2", $ctlObj) + $coreObjs + $linkCommon +
            @("-o", (Join-Path $BuildDir "pmctl.exe")))

        $probeObj = Join-Path $objDir "probe.o"
        Invoke-Step "[cli] src/probe.c" "gcc" ($cFlags + @("-c", "src/probe.c", "-o", $probeObj))
        Invoke-Step "[link] pmprobe.exe" "gcc" @("-O2", $probeObj, (Join-Path $objDir "hidraw.o"),
            (Join-Path $objDir "protocol.o"), "-lsetupapi", "-lhid", "-o", (Join-Path $BuildDir "pmprobe.exe"))

        # 4) Compile self-tests
        Invoke-Step "[test] test_cipher.exe" "gcc" ($cFlags + @("tests/test_cipher.c", (Join-Path $objDir "crypto1.o"), "-o", (Join-Path $BuildDir "test_cipher.exe")))
        Invoke-Step "[test] test_recovery.exe" "gcc" ($cFlags + @("tests/test_recovery.c", (Join-Path $objDir "crypto1.o"), "-o", (Join-Path $BuildDir "test_recovery.exe")))
        Invoke-Step "[test] test_dump.exe" "gcc" ($cFlags + @("tests/test_dump.c", (Join-Path $objDir "dump.o"), (Join-Path $objDir "protocol.o"), "-o", (Join-Path $BuildDir "test_dump.exe")))
        Invoke-Step "[test] test_ndef.exe" "gcc" ($cFlags + @("tests/test_ndef.c", (Join-Path $objDir "ndef.o"), "-o", (Join-Path $BuildDir "test_ndef.exe")))
        Invoke-Step "[test] test_protocol.exe" "gcc" ($cFlags + @("tests/test_protocol.c", (Join-Path $objDir "furui.o"), "-o", (Join-Path $BuildDir "test_protocol.exe")))
        Invoke-Step "[test] test_hardnested.exe" "gcc" ($cFlags + @("tests/test_hardnested.c", "-L$libDir", $hnLib, "-llzma", "-lpthread", "-o", (Join-Path $BuildDir "test_hardnested.exe")))

        # 5) Copy runtime DLLs next to executables for portable standalone execution
        foreach ($dll in @("liblzma-5.dll", "libwinpthread-1.dll", "libgcc_s_seh-1.dll")) {
            $srcDll = Join-Path $mingwBin $dll
            if (Test-Path $srcDll) {
                Copy-Item -Force $srcDll (Join-Path $BuildDir $dll)
            }
        }
    }

    if (-not $SkipTests) {
        Write-Host "`n==> Running self-tests..."
        $ctest = Get-Command ctest -ErrorAction SilentlyContinue
        if ($ctest -and (Test-Path (Join-Path $BuildDir "CTestTestfile.cmake"))) {
            & ctest --test-dir $BuildDir --output-on-failure
            if ($LASTEXITCODE -ne 0) { throw "ctest failed" }
        } else {
            foreach ($t in @("test_cipher.exe", "test_recovery.exe", "test_dump.exe", "test_ndef.exe", "test_protocol.exe", "test_hardnested.exe")) {
                Write-Host "--- $t ---"
                & (Join-Path $BuildDir $t)
                if ($LASTEXITCODE -ne 0) { throw "Self-test failed: $t" }
            }
        }
    }

    Write-Host "`n==> Build & verification succeeded! Binaries in '$BuildDir\':"
    Get-ChildItem $BuildDir -File | Where-Object { $_.Extension -in @('.exe', '.dll') } | Select-Object Name, Length | Format-Table -AutoSize
} finally {
    Pop-Location
}

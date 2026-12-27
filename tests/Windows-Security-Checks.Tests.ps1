BeforeAll {
    $script:CheckScript = (Resolve-Path (Join-Path $PSScriptRoot '..' 'check.ps1')).Path
    $script:OutDir = Join-Path ([IO.Path]::GetTempPath()) ('wsc-pester-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $script:OutDir | Out-Null
}

AfterAll {
    if (Test-Path -LiteralPath $script:OutDir) { Remove-Item -LiteralPath $script:OutDir -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'check.ps1 (demo mode)' {
    It 'parses without syntax errors' {
        $tokens = $null
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($script:CheckScript, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
    }

    It 'writes text, html, json and csv reports' {
        & $script:CheckScript -Demo -OutputDir $script:OutDir -Format Text,Html,Json,Csv -NoPause | Out-Null
        @(Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.json').Count | Should -Be 1
        @(Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.txt').Count | Should -Be 1
        @(Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.html').Count | Should -Be 1
        @(Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.csv').Count | Should -Be 1
    }

    It 'produces a valid JSON report model' {
        $json = Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.json' | Sort-Object LastWriteTime | Select-Object -Last 1
        $r = Get-Content -LiteralPath $json.FullName -Raw | ConvertFrom-Json
        $r.demo | Should -BeTrue
        $r.score | Should -BeGreaterOrEqual 0
        $r.score | Should -BeLessOrEqual 100
        $r.grade | Should -Match '^[A-F]$'
        @($r.checks).Count | Should -Be 27
        @($r.categories).Count | Should -Be 4
        $r.history | Should -BeNullOrEmpty
    }

    It 'exports one CSV row per check' {
        $csv = Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.csv' | Sort-Object LastWriteTime | Select-Object -Last 1
        $rows = Import-Csv -LiteralPath $csv.FullName
        @($rows).Count | Should -Be 27
        @($rows)[0].PSObject.Properties.Name | Should -Contain 'Remediation'
    }

    It 'records a history diff on a second run' {
        Start-Sleep -Seconds 1
        & $script:CheckScript -Demo -OutputDir $script:OutDir -Format Json -NoPause | Out-Null
        $json = Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.json' | Sort-Object LastWriteTime | Select-Object -Last 1
        $r = Get-Content -LiteralPath $json.FullName -Raw | ConvertFrom-Json
        $r.history | Should -Not -BeNullOrEmpty
        @($r.history.newIssues).Count | Should -Be 0
        @($r.history.resolved).Count | Should -Be 0
        $r.history.scoreDelta | Should -Be 0
    }

    It 'keeps -Fix disabled in demo mode' {
        Start-Sleep -Seconds 1
        $out = (& $script:CheckScript -Demo -Fix -OutputDir $script:OutDir -Format Json -NoPause 6>&1 | Out-String)
        $out | Should -Match 'Demo mode: -Fix is ignored'
    }

    It 'includes CIS, NIS2, and ISO 27001 control mappings in JSON and CSV reports' {
        $json = Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.json' | Sort-Object LastWriteTime | Select-Object -Last 1
        $r = Get-Content -LiteralPath $json.FullName -Raw | ConvertFrom-Json
        $r.checks[0].controls.cis | Should -Not -BeNullOrEmpty
        $r.checks[0].controls.nis2 | Should -Not -BeNullOrEmpty
        $r.checks[0].controls.iso27001 | Should -Not -BeNullOrEmpty

        $csv = Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.csv' | Sort-Object LastWriteTime | Select-Object -Last 1
        $rows = Import-Csv -LiteralPath $csv.FullName
        @($rows)[0].PSObject.Properties.Name | Should -Contain 'CIS'
        @($rows)[0].PSObject.Properties.Name | Should -Contain 'NIS2'
        @($rows)[0].PSObject.Properties.Name | Should -Contain 'ISO27001'
    }

    It 'exports a valid SARIF 2.1.0 report when -Format Sarif is requested' {
        & $script:CheckScript -Demo -OutputDir $script:OutDir -Format Sarif -NoPause | Out-Null
        $sarifFile = Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.sarif' | Sort-Object LastWriteTime | Select-Object -Last 1
        $sarifFile | Should -Not -BeNullOrEmpty
        $sarif = Get-Content -LiteralPath $sarifFile.FullName -Raw | ConvertFrom-Json
        $sarif.version | Should -Be '2.1.0'
        $sarif.runs[0].tool.driver.name | Should -Be 'Windows-Security-Checks'
        @($sarif.runs[0].results).Count | Should -BeGreaterThan 0
    }

    It 'rolls up multiple host JSON reports via -MergeReports' {
        $fleetDir = Join-Path $script:OutDir 'fleet-in'
        $fleetOut = Join-Path $script:OutDir 'fleet-out'
        New-Item -ItemType Directory -Force -Path $fleetDir, $fleetOut | Out-Null
        $srcJson = Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.json' | Sort-Object LastWriteTime | Select-Object -Last 1
        $raw = Get-Content -LiteralPath $srcJson.FullName -Raw
        Set-Content -Path (Join-Path $fleetDir 'SecurityReport_hostA.json') -Value ($raw -replace '"computer":\s*"[^"]+"', '"computer": "HOST-A"') -Encoding UTF8
        Set-Content -Path (Join-Path $fleetDir 'SecurityReport_hostB.json') -Value ($raw -replace '"computer":\s*"[^"]+"', '"computer": "HOST-B"') -Encoding UTF8

        & $script:CheckScript -MergeReports $fleetDir -OutputDir $fleetOut -NoPause | Out-Null
        $fleetCsv = Get-ChildItem -LiteralPath $fleetOut -Filter 'FleetScorecard_*.csv' | Select-Object -First 1
        $fleetHtml = Get-ChildItem -LiteralPath $fleetOut -Filter 'FleetScorecard_*.html' | Select-Object -First 1
        $fleetCsv | Should -Not -BeNullOrEmpty
        $fleetHtml | Should -Not -BeNullOrEmpty
        $rows = Import-Csv -LiteralPath $fleetCsv.FullName
        @($rows).Count | Should -Be 2
        (Get-Content -LiteralPath $fleetHtml.FullName -Raw) | Should -Match 'HOST-A'
    }
}

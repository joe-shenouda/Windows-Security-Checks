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
        @($r.checks).Count | Should -Be 21
        @($r.categories).Count | Should -Be 4
        $r.history | Should -BeNullOrEmpty
    }

    It 'exports one CSV row per check' {
        $csv = Get-ChildItem -LiteralPath $script:OutDir -Filter 'SecurityReport_demo_*.csv' | Sort-Object LastWriteTime | Select-Object -Last 1
        $rows = Import-Csv -LiteralPath $csv.FullName
        @($rows).Count | Should -Be 21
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
}

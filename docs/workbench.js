/**
 * Pure Windows-Security-Checks Fleet Posture, Compliance & Baseline Drift Engine.
 * Zero dependencies; runs identically in browser ESM and Node tests.
 */

export function scoreToGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export function diffBaselineReports(baseline, current) {
  const baseMap = new Map((baseline?.checks || []).map((c) => [c.name, c]));
  const curMap = new Map((current?.checks || []).map((c) => [c.name, c]));
  const regressions = [];
  const resolved = [];
  const stillOpen = [];

  for (const [name, cur] of curMap.entries()) {
    const prev = baseMap.get(name);
    const prevStatus = prev ? prev.status : 'Missing';
    if (cur.status !== 'Good' && (prevStatus === 'Good' || prevStatus === 'Missing')) {
      regressions.push({ name, category: cur.category, previous: prevStatus, current: cur.status, remediation: cur.remediation || '' });
    } else if (cur.status === 'Good' && prev && prev.status !== 'Good') {
      resolved.push({ name, category: cur.category, previous: prev.status, current: cur.status });
    } else if (cur.status !== 'Good') {
      stillOpen.push({ name, category: cur.category, previous: prevStatus, current: cur.status, remediation: cur.remediation || '' });
    }
  }

  const prevScore = Number(baseline?.score ?? 0);
  const curScore = Number(current?.score ?? 0);
  return {
    baselineHost: baseline?.computer || 'baseline',
    currentHost: current?.computer || 'current',
    previousScore: prevScore,
    currentScore: curScore,
    scoreDelta: Math.round((curScore - prevScore) * 10) / 10,
    previousGrade: baseline?.grade || scoreToGrade(prevScore),
    currentGrade: current?.grade || scoreToGrade(curScore),
    regressions,
    resolved,
    stillOpen,
  };
}

export function computeComplianceScorecard(reports) {
  const list = Array.isArray(reports) ? reports : [reports].filter(Boolean);
  const frameworks = [
    { key: 'cis', label: 'CIS Benchmark (Windows 11)' },
    { key: 'nis2', label: 'EU NIS2 Directive (Art. 21)' },
    { key: 'iso27001', label: 'ISO/IEC 27001:2022' },
  ];
  return frameworks.map(({ key, label }) => {
    let earned = 0;
    let total = 0;
    let failing = 0;
    for (const rep of list) {
      for (const chk of rep.checks || []) {
        if (!chk.controls || !chk.controls[key]) continue;
        if (chk.status === 'Error') continue;
        total += 1;
        if (chk.status === 'Good') earned += 1;
        else if (chk.status === 'Warning') { earned += 0.5; failing += 1; }
        else failing += 1;
      }
    }
    const pct = total ? Math.round((earned / total) * 100) : 100;
    return { framework: key, label, pct, grade: scoreToGrade(pct), totalEvaluated: total, failingChecks: failing };
  });
}

export function computeFleetSummary(reports) {
  const list = (Array.isArray(reports) ? reports : [reports]).filter(Boolean);
  if (!list.length) {
    return { hostCount: 0, avgScore: 0, fleetGrade: 'F', hosts: [], topRecurringIssues: [] };
  }
  const hosts = list.map((r) => ({
    computer: r.computer || 'Unknown-Host',
    score: Number(r.score ?? 0),
    grade: r.grade || scoreToGrade(Number(r.score ?? 0)),
    bad: Number(r.counts?.Bad ?? (r.checks || []).filter((c) => c.status === 'Bad').length),
    warning: Number(r.counts?.Warning ?? (r.checks || []).filter((c) => c.status === 'Warning').length),
    good: Number(r.counts?.Good ?? (r.checks || []).filter((c) => c.status === 'Good').length),
  })).sort((a, b) => a.score - b.score);

  const avgScore = Math.round(hosts.reduce((acc, h) => acc + h.score, 0) / hosts.length);
  const issueCounts = new Map();
  for (const r of list) {
    for (const c of r.checks || []) {
      if (c.status === 'Good') continue;
      const cur = issueCounts.get(c.name) || { name: c.name, category: c.category, severity: c.status, hosts: [], remediation: c.remediation || '' };
      cur.hosts.push(r.computer || 'Unknown-Host');
      if (c.status === 'Bad') cur.severity = 'Bad';
      issueCounts.set(c.name, cur);
    }
  }
  const topRecurringIssues = [...issueCounts.values()]
    .sort((a, b) => (b.severity === 'Bad' ? 1 : 0) - (a.severity === 'Bad' ? 1 : 0) || b.hosts.length - a.hosts.length || a.name.localeCompare(b.name));

  return {
    hostCount: hosts.length,
    avgScore,
    fleetGrade: scoreToGrade(avgScore),
    hosts,
    topRecurringIssues,
  };
}

export function generateRemediationScript(reports) {
  const summary = computeFleetSummary(reports);
  const lines = [
    '#Requires -RunAsAdministrator',
    '<#',
    '  Windows-Security-Checks — Generated Hardening Plan',
    `  Hosts analyzed: ${summary.hostCount} | Fleet Avg Score: ${summary.avgScore}/100 (${summary.fleetGrade})`,
    '  Review every action carefully and test with -WhatIf before production rollout.',
    '#>',
    '',
    '# Step 1: Preview built-in conservative fixes with -WhatIf:',
    '# .\\check.ps1 -Fix -WhatIf',
    '',
  ];
  if (!summary.topRecurringIssues.length) {
    lines.append ? null : lines.push('Write-Host "All evaluated checks passed. No remediation required." -ForegroundColor Green');
    return lines.join('\n') + '\n';
  }
  for (const issue of summary.topRecurringIssues) {
    lines.push(`# [${issue.severity.toUpperCase()}] ${issue.name} (${issue.category}) — Affected: ${issue.hosts.join(', ')}`);
    if (issue.remediation) {
      lines.push(`# Recommended fix: ${issue.remediation}`);
    }
    lines.push(`Write-Host "Reviewing: ${issue.name.replace(/"/g, "'")}" -ForegroundColor Yellow`);
    lines.push('');
  }
  return lines.join('\n') + '\n';
}

export const SAMPLE_FLEET_REPORTS = [
  {
    computer: 'WKS-FINANCE-01',
    score: 89,
    grade: 'B',
    counts: { Good: 23, Warning: 2, Bad: 2, Error: 0 },
    checks: [
      { category: 'Core platform security', name: 'Secure Boot', status: 'Good', message: 'Enabled.', remediation: '', controls: { cis: 'CIS 1.1', nis2: 'NIS2 Art.21(2)(a)', iso27001: 'A.8.9' } },
      { category: 'Core platform security', name: 'BitLocker', status: 'Good', message: 'Encrypted.', remediation: '', controls: { cis: 'CIS 18.10.9', nis2: 'NIS2 Art.21(2)(h)', iso27001: 'A.8.24' } },
      { category: 'Protection', name: 'Controlled Folder Access', status: 'Warning', message: 'Audit mode only.', remediation: 'Set-MpPreference -EnableControlledFolderAccess Enabled', controls: { cis: 'CIS 18.10.43', nis2: 'NIS2 Art.21(2)(b)', iso27001: 'A.8.7' } },
      { category: 'Policy and hardening', name: 'SMB Signing and Encryption', status: 'Bad', message: 'SMB encryption disabled.', remediation: 'Set-SmbServerConfiguration -EncryptData $true -RequireSecuritySignature $true -Force', controls: { cis: 'CIS 2.3.9', nis2: 'NIS2 Art.21(2)(h)', iso27001: 'A.8.24' } },
    ],
  },
  {
    computer: 'WKS-ENG-14',
    score: 68,
    grade: 'D',
    counts: { Good: 17, Warning: 4, Bad: 6, Error: 0 },
    checks: [
      { category: 'Core platform security', name: 'Secure Boot', status: 'Good', message: 'Enabled.', remediation: '', controls: { cis: 'CIS 1.1', nis2: 'NIS2 Art.21(2)(a)', iso27001: 'A.8.9' } },
      { category: 'Core platform security', name: 'BitLocker', status: 'Bad', message: 'System drive not encrypted.', remediation: 'Enable-BitLocker -MountPoint C: -EncryptionMethod XtsAes256 -TpmProtector', controls: { cis: 'CIS 18.10.9', nis2: 'NIS2 Art.21(2)(h)', iso27001: 'A.8.24' } },
      { category: 'Protection', name: 'Controlled Folder Access', status: 'Bad', message: 'Disabled.', remediation: 'Set-MpPreference -EnableControlledFolderAccess Enabled', controls: { cis: 'CIS 18.10.43', nis2: 'NIS2 Art.21(2)(b)', iso27001: 'A.8.7' } },
      { category: 'Policy and hardening', name: 'SMB Signing and Encryption', status: 'Bad', message: 'SMB signing not required.', remediation: 'Set-SmbServerConfiguration -EncryptData $true -RequireSecuritySignature $true -Force', controls: { cis: 'CIS 2.3.9', nis2: 'NIS2 Art.21(2)(h)', iso27001: 'A.8.24' } },
    ],
  },
  {
    computer: 'WKS-EXEC-03',
    score: 96,
    grade: 'A',
    counts: { Good: 26, Warning: 1, Bad: 0, Error: 0 },
    checks: [
      { category: 'Core platform security', name: 'Secure Boot', status: 'Good', message: 'Enabled.', remediation: '', controls: { cis: 'CIS 1.1', nis2: 'NIS2 Art.21(2)(a)', iso27001: 'A.8.9' } },
      { category: 'Core platform security', name: 'BitLocker', status: 'Good', message: 'Encrypted.', remediation: '', controls: { cis: 'CIS 18.10.9', nis2: 'NIS2 Art.21(2)(h)', iso27001: 'A.8.24' } },
      { category: 'Protection', name: 'Controlled Folder Access', status: 'Good', message: 'Enabled.', remediation: '', controls: { cis: 'CIS 18.10.43', nis2: 'NIS2 Art.21(2)(b)', iso27001: 'A.8.7' } },
      { category: 'Policy and hardening', name: 'SMB Signing and Encryption', status: 'Warning', message: 'Client signing optional.', remediation: 'Set-SmbClientConfiguration -RequireSecuritySignature $true -Force', controls: { cis: 'CIS 2.3.9', nis2: 'NIS2 Art.21(2)(h)', iso27001: 'A.8.24' } },
    ],
  },
];

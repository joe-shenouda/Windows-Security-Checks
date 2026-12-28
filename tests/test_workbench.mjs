import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {
  SAMPLE_FLEET_REPORTS,
  diffBaselineReports,
  computeComplianceScorecard,
  computeFleetSummary,
  generateRemediationScript,
} from '../docs/workbench.js';

test('diffBaselineReports detects regressions, resolved checks, and scoreDelta', () => {
  const diff = diffBaselineReports(SAMPLE_FLEET_REPORTS[0], SAMPLE_FLEET_REPORTS[1]);
  assert.equal(diff.scoreDelta, -21);
  assert.ok(diff.regressions.some((r) => r.name === 'BitLocker'));

  const improved = diffBaselineReports(SAMPLE_FLEET_REPORTS[1], SAMPLE_FLEET_REPORTS[2]);
  assert.equal(improved.scoreDelta, 28);
  assert.ok(improved.resolved.some((r) => r.name === 'BitLocker'));
  assert.ok(improved.resolved.some((r) => r.name === 'Controlled Folder Access'));
});

test('computeComplianceScorecard evaluates CIS, NIS2, and ISO 27001', () => {
  const sc = computeComplianceScorecard(SAMPLE_FLEET_REPORTS);
  assert.equal(sc.length, 3);
  for (const fw of sc) {
    assert.ok(fw.pct >= 0 && fw.pct <= 100);
    assert.ok(fw.totalEvaluated > 0);
  }
});

test('computeFleetSummary and generateRemediationScript rank recurring issues', () => {
  const sum = computeFleetSummary(SAMPLE_FLEET_REPORTS);
  assert.equal(sum.hostCount, 3);
  assert.equal(sum.hosts[0].computer, 'WKS-ENG-14');
  const ps1 = generateRemediationScript(SAMPLE_FLEET_REPORTS);
  assert.match(ps1, /#Requires -RunAsAdministrator/);
  assert.match(ps1, /SMB Signing and Encryption/);
});

test('embedded HTML dashboard JS in check.ps1 parses cleanly without syntax errors', () => {
  const ps1 = fs.readFileSync('check.ps1', 'utf8');
  const start = ps1.lastIndexOf('<script>');
  const end = ps1.lastIndexOf('</script>');
  assert.ok(start > 0 && end > start);
  const js = ps1.slice(start + 8, end).replace('__REPORT_DATA__', '{}');
  new vm.Script(js);
});

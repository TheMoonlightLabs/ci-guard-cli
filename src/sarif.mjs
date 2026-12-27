import { RULES } from './audit.mjs';

function mapLevel(severity) {
  if (severity === 'error') return 'error';
  if (severity === 'warn' || severity === 'warning') return 'warning';
  return 'note';
}

export function toSarif(results) {
  const rules = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.shortDescription },
    defaultConfiguration: { level: mapLevel(r.severity) },
  }));

  const sarifResults = [];
  for (const res of results) {
    const uri = encodeURI(String(res.file || 'workflow.yml').replace(/\\/g, '/'));
    for (const f of res.findings || []) {
      sarifResults.push({
        ruleId: f.ruleId,
        level: mapLevel(f.severity),
        message: { text: f.message },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri },
              region: { startLine: f.line || 1 },
            },
          },
        ],
      });
    }
  }

  return {
    $schema: 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ci-guard',
            version: '0.1.0',
            rules,
          },
        },
        results: sarifResults,
      },
    ],
  };
}

import { readFile } from 'node:fs/promises';
import { verifyOpenApiPolicyCoverage } from '../api/_lib/authorization.js';

const [specPath, policyPath] = process.argv.slice(2);
if (!specPath || !policyPath) {
  console.error('Usage: node scripts/check-openapi-coverage.mjs <openapi.json> <authorization-routes.json>');
  process.exit(2);
}

const spec = JSON.parse(await readFile(specPath, 'utf8'));
const policyDoc = JSON.parse(await readFile(policyPath, 'utf8'));
const routes = Array.isArray(policyDoc) ? policyDoc : (Array.isArray(policyDoc?.routes) ? policyDoc.routes : []);
const report = verifyOpenApiPolicyCoverage(spec, routes);

if (!report.ok) {
  console.error(`[ArixShield] OpenAPI policy coverage FAILED: ${report.uncoveredMutating.length} uncovered mutating operation(s):`);
  for (const item of report.uncoveredMutating) console.error(`  - ${item.method} ${item.path}`);
  process.exit(1);
}
console.log(`[ArixShield] OpenAPI policy coverage PASSED: ${report.coveredOperations}/${report.totalOperations} operations covered (0 uncovered mutating routes).`);

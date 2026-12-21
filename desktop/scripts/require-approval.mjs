import {execFileSync} from 'node:child_process';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

// Use the permanent account ID, independent of login changes or reassignment.
const ownerId = 3373530;
const environments = ['proxy-windows', 'proxy-apple', 'proxy-updater', 'proxy-fairu'];

export function requireApproval(environment, reviews) {
  if (!environments.includes(environment) || !Array.isArray(reviews)) {
    throw Error('Invalid desktop release environment or review history');
  }
  const approvals = reviews.filter(review => review.state === 'approved' &&
    review.environments.some(item => item.name === environment));
  if (!approvals.length || approvals.some(review => review.user?.id !== ownerId)) {
    throw Error('Expected only the designated owner’s approval for ' + environment);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const {GITHUB_RUN_ID, GITHUB_REPOSITORY} = process.env;
  if (!/^\d+$/.test(GITHUB_RUN_ID ?? '') || GITHUB_REPOSITORY !== 'sushidev-team/unifi-voucher-proxy') {
    throw Error('Expected a proxy release workflow run');
  }
  const history = execFileSync('gh', [
    'api', `repos/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}/approvals`,
  ], {encoding: 'utf8', timeout: 30000});
  requireApproval(process.argv[2], JSON.parse(history));
}

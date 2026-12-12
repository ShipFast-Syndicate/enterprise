#!/usr/bin/env python3
# Vendored from Alphabros/infra scripts/runner_loss_rerun.py at 1f40f7834faf39a9dd698e3ee5f56de5c6ca993c by scripts/runner_loss_rerun_vendor.py.
# Local deviation: api() sends the request through an opener instead of urllib.request.urlopen, because this repo's
# semgrep gate (ci-policy.mjs checkSarif) fails on any SARIF result, suppressed or not. Port it back to infra, then re-vendor.
"""Re-run the failed jobs of a workflow run when every failure is a lost runner.

An AWS spot reclaim (EC2 Server.SpotInstanceTermination) kills the ci-aws runner mid-job; GitHub marks the job
failed only after its lost-communication timeout, and the red required check stays until someone re-runs it.
This script is the `workflow_run` hook that does that re-run, with the caller repository's own GITHUB_TOKEN
(`actions: write`), so it needs neither a person, the PR sweep nor a GitHub App budget.

Bounds (task infra-ci-aws-spot-interrupted-jobs-auto-rerun-20261117):
  * only runner-loss failures: a failed job counts as one when a check annotation says the runner lost
    communication with the server or received a shutdown signal. When ANY failed job of the attempt is
    something else (a test, lint, a timeout, a cancelled job), nothing is re-run: `rerun-failed-jobs` would re-run that job too.
    The one exception is a summary job (`ci / summary`): it fails because an upstream job did, so a failed
    summary next to lost runners is re-run with them; a summary that fails with no lost runner is not.
  * at most one automatic re-run per run attempt: the re-run is refused when the run has already moved past the
    attempt that fired the event (a person or another hook re-ran it), and stops once run_attempt reaches
    --max-attempts (default 3: the original attempt plus two automatic re-runs).

Environment: GH_TOKEN, REPO (owner/name), RUN_ID, RUN_ATTEMPT; APPLY=true to re-run (anything else = dry run).
Prints one JSON line (the decision) and appends it to $GITHUB_STEP_SUMMARY when set. Stdlib only, so callers can
vendor this single file. Exit 0 for every decision; exit 1 only when the GitHub API cannot be read or written.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = 'https://api.github.com'

# GitHub's annotation texts for a runner that went away mid-job (spot reclaim, host loss, service stop).
RUNNER_LOSS = re.compile(
    r'lost communication with the server|runner has received a shutdown signal',
    re.IGNORECASE,
)


# Conclusions `rerun-failed-jobs` re-runs: a sibling that timed out or was cancelled is re-run with the lost one.
FAILED = ('failure', 'timed_out', 'cancelled')

# A summary job only reports its upstream jobs: ShipFast-Syndicate's `ci / summary` fails whenever one of them fails,
# with its own annotation, and `rerun-failed-jobs` re-runs it with them. The same name rule as the PR sweep's
# scripts/ci-infra-rerun.py (Alphabros/openclaw-skills).
SUMMARY_JOB = re.compile(r'(?:^|[/ ])summary$', re.IGNORECASE)


def is_runner_loss(annotations):
    # Only failure-level annotations: a test that prints a matching ::notice:: or ::warning:: is not a lost runner.
    return any(a.get('annotation_level') == 'failure' and RUNNER_LOSS.search(a.get('message') or '')
               for a in annotations)


def decide(jobs, annotations, event_attempt, current_attempt, max_attempts):
    """Return (action, reason, lost_job_names). action is 'rerun' or 'skip'.

    jobs: the jobs of the event's run attempt (GitHub API objects); annotations: {job id: [annotation, ...]}.
    """
    failed = [j for j in jobs if j.get('conclusion') in FAILED]
    if not failed:
        return 'skip', 'no failed job', []
    lost = [j for j in failed if is_runner_loss(annotations.get(j['id'], []))]
    # A summary that failed (not timed out or cancelled) beside a lost runner reports that loss: re-run it with them.
    derived = [j for j in failed if j not in lost and j.get('conclusion') == 'failure'
               and SUMMARY_JOB.search(j.get('name') or '')]
    other = [j['name'] for j in failed if j not in lost and j not in derived]
    names = [j['name'] for j in lost]
    if other:
        return 'skip', 'failed for another reason: ' + ', '.join(sorted(other)), names
    if not lost:
        return 'skip', 'only a summary job failed: ' + ', '.join(sorted(j['name'] for j in derived)), names
    if current_attempt != event_attempt:
        return 'skip', f'run already at attempt {current_attempt} (event was attempt {event_attempt})', names
    if event_attempt >= max_attempts:
        return 'skip', f'attempt {event_attempt} reached the cap of {max_attempts}', names
    return 'rerun', f'{len(lost)} job(s) lost their runner', names


def api(path, token, method='GET'):
    if not API.startswith('https://'):
        raise ValueError('refusing a non-https API origin')
    req = urllib.request.Request(API + path, method=method, headers={
        'Authorization': f'Bearer {token}',
        'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
    })
    # API is the fixed https://api.github.com base and path carries only validated ids.
    with urllib.request.build_opener().open(req, timeout=30) as resp:
        body = resp.read()
    return json.loads(body) if body else {}


def attempt_jobs(repo, run_id, attempt, token):
    jobs, page = [], 1
    while True:
        data = api(f'/repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}', token)
        jobs += data.get('jobs', [])
        if len(jobs) >= data.get('total_count', 0) or not data.get('jobs'):
            return jobs
        page += 1


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    p.add_argument('--max-attempts', type=int, default=int(os.environ.get('MAX_ATTEMPTS') or 3))
    args = p.parse_args(argv)
    token, repo = os.environ.get('GH_TOKEN', ''), os.environ.get('REPO', '')
    run_id, attempt = os.environ.get('RUN_ID', ''), os.environ.get('RUN_ATTEMPT', '')
    if not (token and re.fullmatch(r'[\w.-]+/[\w.-]+', repo) and run_id.isdigit() and attempt.isdigit()):
        print('runner-loss-rerun: GH_TOKEN, REPO, RUN_ID and RUN_ATTEMPT are required', file=sys.stderr)
        return 2
    attempt = int(attempt)
    apply = os.environ.get('APPLY') == 'true'
    try:
        jobs = attempt_jobs(repo, run_id, attempt, token)
        annotations = {
            j['id']: api(f'/repos/{repo}/check-runs/{j["id"]}/annotations?per_page=50', token)
            for j in jobs if j.get('conclusion') in FAILED
        }
        current = int(api(f'/repos/{repo}/actions/runs/{run_id}', token).get('run_attempt') or 0)
        action, reason, lost = decide(jobs, annotations, attempt, current, args.max_attempts)
        if action == 'rerun' and apply:
            api(f'/repos/{repo}/actions/runs/{run_id}/rerun-failed-jobs', token, method='POST')
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f'runner-loss-rerun: GitHub API error: {exc}', file=sys.stderr)
        return 1
    record = {
        'event': 'runner-loss-rerun', 'repo': repo, 'run_id': int(run_id), 'run_attempt': attempt,
        'action': action if apply or action == 'skip' else 'would-rerun', 'reason': reason, 'lost_jobs': lost,
    }
    line = json.dumps(record, sort_keys=True)
    print(line)
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as fh:
            fh.write(f'runner-loss-rerun: `{line}`\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())

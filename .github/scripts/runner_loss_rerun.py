#!/usr/bin/env python3
# Vendored from Alphabros/infra scripts/runner_loss_rerun.py at 023553b94c14615bd706625546d002046eb1b002 by scripts/runner_loss_rerun_vendor.py.
# Do not edit here: re-run the vendor script from infra.
"""Re-run the failed jobs of a workflow run when every failure is a lost runner.

An AWS spot reclaim (EC2 Server.SpotInstanceTermination) kills the ci-aws runner mid-job; GitHub marks the job
failed only after its lost-communication timeout, and the red required check stays until someone re-runs it.
This script is the `workflow_run` hook that does that re-run, with the caller repository's own GITHUB_TOKEN
(`actions: write`), so it needs neither a person, the PR sweep nor a GitHub App budget.

Bounds (task infra-ci-aws-spot-interrupted-jobs-auto-rerun-20261117):
  * only runner-loss failures: a failed job counts as one when a check annotation says the runner lost
    communication with the server or received a shutdown signal, or, for a container job, when its log shows
    the Docker daemon died under it (is_dockerd_loss() below: a spot reclaim stops dockerd before the runner, so
    GitHub writes no lost-runner annotation; task infra-runner-loss-rerun-cover-docker-daemon-loss-20261223).
    When ANY failed job of the attempt is something else (a test, lint, a timeout, a cancelled job), nothing is re-run: `rerun-failed-jobs` would re-run that job too.
    The one exception is a summary job (`ci / summary`): it fails because an upstream job did, so a failed
    summary next to lost runners is re-run with them; a summary that fails with no lost runner is not.
    Likewise a job that failed (not timed out or cancelled) and `needs`, directly or through other jobs, a job
    that lost its runner is that loss's consequence (a verdict guard under `if: always()` reading
    `needs.<job>.result` or its outputs): it is re-run with them. The `needs` graph is read from the run's workflow
    file at its head commit; when that file cannot be read, only the summary rule applies.
  * at most one automatic re-run per run attempt: the re-run is refused when the run has already moved past the
    attempt that fired the event (a person or another hook re-ran it), and stops once run_attempt reaches
    --max-attempts (default 3: the original attempt plus two automatic re-runs).
  * a deploy workflow (named in DEPLOY_WORKFLOWS) is re-run only while the run's sha is still the tip of its
    branch: `rerun-failed-jobs` replays the old sha, so re-running a deploy a newer push superseded would roll the
    environment back. A superseded deploy is skipped (the newer push deploys); a current one is re-run, so a lost
    runner never leaves the branch undeployed (task infra-runner-loss-rerun-does-not-cover-deploy-workflows-20261210).

Environment: GH_TOKEN, REPO (owner/name), RUN_ID, RUN_ATTEMPT; APPLY=true to re-run (anything else = dry run);
optional DEPLOY_WORKFLOWS, the `;`-separated names of the watched workflows that deploy.
Prints one JSON line (the decision) and appends it to $GITHUB_STEP_SUMMARY when set. Stdlib only, so callers can
vendor this single file. Exit 0 for every decision; exit 1 only when the GitHub API cannot be read or written.
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

API = 'https://api.github.com'

# GitHub's annotation texts for a runner that went away mid-job (spot reclaim, host loss, service stop).
RUNNER_LOSS = re.compile(
    r'lost communication with the server|runner has received a shutdown signal',
    re.IGNORECASE,
)

# A container job whose Docker daemon died mid-step (klar run 51202512820 attempt 1, 2026-12-23): the running
# step's `docker exec` ends with exit code 255 and no error of its own, then every later step and the container
# teardown fails to reach the daemon socket. The runner process survives, so no annotation names a lost runner.
DOCKER_EXEC_LOST = re.compile(r'##\[error\]Process completed with exit code 255\.$')
DOCKERD_GONE = re.compile(r'error during connect: \w+ "http://%2Fvar%2Frun%2Fdocker\.sock/[^"]*": '
                          r'(?:read unix [^ ]*: read: connection reset by peer|EOF)$')
LOG_STAMP = re.compile(r'^\d{4}-\d\d-\d\dT[\d:.]+Z ')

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


def is_dockerd_loss(log):
    """True when a job log shows the Docker daemon dying under a container job.

    The first error of the job must be the bare exit code 255 of the running step (anything before it means the
    step failed on its own), and every later error must directly follow a failed connect to the daemon socket,
    with at least one such error: one later error of another kind means the job also failed for its own reason.
    """
    lines = [LOG_STAMP.sub('', line).rstrip() for line in (log or '').splitlines()]
    lines = [line for line in lines if line]
    errors = [i for i, line in enumerate(lines) if line.startswith('##[error]')]
    if len(errors) < 2 or not DOCKER_EXEC_LOST.match(lines[errors[0]]):
        return False
    return all(i > 0 and DOCKERD_GONE.search(lines[i - 1]) for i in errors[1:])


def _scalar(value):
    # A plain or quoted YAML scalar on one line, without its trailing comment.
    value = value.strip()
    if value[:1] in ('"', "'"):
        end = value.find(value[0], 1)
        return value[1:end] if end > 0 else value[1:]
    return re.sub(r'\s+#.*$', '', value).strip()


def workflow_needs(text):
    """Return {job key: {'name': display name or None, 'needs': [job keys]}} from a workflow file.

    A narrow, stdlib-only reading of the top-level `jobs:` map: each job's `name:` and `needs:` (a scalar, a flow
    list or a block list). Anything it cannot read is left out, which only narrows the re-run.
    """
    jobs, lines, i = {}, text.splitlines(), 0
    while i < len(lines) and not re.match(r'jobs:\s*(#.*)?$', lines[i]):
        i += 1
    job_indent = child_indent = None
    key = None
    for raw in lines[i + 1:]:
        if not raw.strip() or raw.lstrip().startswith('#'):
            continue
        indent = len(raw) - len(raw.lstrip(' '))
        if indent == 0:
            break
        if job_indent is None:
            job_indent = indent
        if indent == job_indent:
            m = re.match(r'\s*([\w-]+)\s*:\s*(#.*)?$', raw)
            key = m.group(1) if m else None
            if key:
                jobs[key] = {'name': None, 'needs': [], 'block': False}
            child_indent = None
            continue
        if key is None or indent < job_indent:
            continue
        if child_indent is None:
            child_indent = indent
        job = jobs[key]
        if indent == child_indent and not raw.lstrip().startswith('- '):
            job['block'] = False
            m = re.match(r'\s*(name|needs)\s*:(.*)$', raw)
            if not m:
                continue
            value = m.group(2).strip()
            if m.group(1) == 'name':
                name = _scalar(value)
                job['name'] = name if name and name[0] not in '>|' else None
            elif value.startswith('['):
                job['needs'] = [_scalar(v) for v in value.strip('[]').split(',') if _scalar(v)]
            elif value and not value.startswith('#'):
                job['needs'] = [_scalar(value)]
            else:
                job['block'] = True
        elif job['block'] and raw.lstrip().startswith('- ') and indent >= child_indent:
            job['needs'].append(_scalar(raw.lstrip()[2:]))
    return {k: {'name': v['name'], 'needs': v['needs']} for k, v in jobs.items()}


def _job_keys(api_name, workflow):
    # The workflow job keys an API job name comes from: its display name (`name:`, or the key), with any
    # `${{ }}` expression as a wildcard, optionally followed by a matrix ` (a, b)` and a reusable workflow ` / job`.
    keys = set()
    for key, spec in workflow.items():
        display = spec['name'] or key
        pattern = '.+?'.join(re.escape(part) for part in re.split(r'\$\{\{.*?\}\}', display))
        if re.fullmatch(pattern + r'(?: \(.*\))?(?: / .*)?', api_name or '', re.DOTALL):
            keys.add(key)
    return keys


def _upstream(keys, workflow):
    # Every job key the given keys need, directly or through other jobs.
    seen, todo = set(), list(keys)
    while todo:
        for need in workflow.get(todo.pop(), {}).get('needs', []):
            if need not in seen:
                seen.add(need)
                todo.append(need)
    return seen


def decide(jobs, annotations, event_attempt, current_attempt, max_attempts, workflow=None, logs=None):
    """Return (action, reason, lost_job_names). action is 'rerun' or 'skip'.

    jobs: the jobs of the event's run attempt (GitHub API objects); annotations: {job id: [annotation, ...]};
    workflow: the run's workflow_needs() map, or None when the workflow file could not be read;
    logs: {job id: job log text} for the failed jobs no annotation marks as lost (see needs_log()).
    """
    logs = logs or {}
    failed = [j for j in jobs if j.get('conclusion') in FAILED]
    if not failed:
        return 'skip', 'no failed job', []
    lost = [j for j in failed if is_runner_loss(annotations.get(j['id'], [])) or is_dockerd_loss(logs.get(j['id']))]
    lost_keys = set().union(*(_job_keys(j.get('name'), workflow) for j in lost)) if workflow else set()

    def downstream_of_lost(j):
        own = _job_keys(j.get('name'), workflow) if workflow else set()
        return bool(own) and not own & lost_keys and bool(_upstream(own, workflow) & lost_keys)

    # A summary, or a job that needs a lost one, that failed (not timed out or cancelled) beside a lost runner
    # reports that loss: re-run it with them.
    derived = [j for j in failed if j not in lost and j.get('conclusion') == 'failure'
               and (SUMMARY_JOB.search(j.get('name') or '') or downstream_of_lost(j))]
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


def needs_log(j, annotations):
    """Whether a job's log is worth a read: it failed (not timed out or cancelled), is no summary job, and no
    annotation already says it lost its runner. Only a log can show a Docker daemon death."""
    return (j.get('conclusion') == 'failure' and not SUMMARY_JOB.search(j.get('name') or '')
            and not is_runner_loss(annotations.get(j['id'], [])))


def api(path, token, method='GET', raw=False):
    """Call the GitHub API: the decoded JSON, or with raw=True the body text (a job log)."""
    if not API.startswith('https://'):
        raise ValueError('refusing a non-https API origin')
    req = urllib.request.Request(API + path, method=method, headers={
        'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
    })
    # Not forwarded on a redirect: a job log answers 302 to a pre-signed storage URL that must not get the token.
    req.add_unredirected_header('Authorization', f'Bearer {token}')
    # API is the fixed https://api.github.com base and path carries only validated ids.
    with urllib.request.build_opener().open(req, timeout=30) as resp:
        body = resp.read()
    if raw:
        return body.decode('utf-8', 'replace')
    return json.loads(body) if body else {}


def attempt_jobs(repo, run_id, attempt, token):
    jobs, page = [], 1
    while True:
        data = api(f'/repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}', token)
        jobs += data.get('jobs', [])
        if len(jobs) >= data.get('total_count', 0) or not data.get('jobs'):
            return jobs
        page += 1


def run_workflow(repo, run, token):
    """The run's workflow_needs() map from its workflow file at the run's head commit, or None."""
    path, sha = run.get('path') or '', run.get('head_sha') or ''
    if not (re.fullmatch(r'\.github/workflows/[\w.-]+\.ya?ml', path) and re.fullmatch(r'[0-9a-f]{40}', sha)):
        return None
    try:
        content = api(f'/repos/{repo}/contents/{path}?ref={sha}', token).get('content') or ''
        return workflow_needs(base64.b64decode(content).decode('utf-8')) or None
    except (urllib.error.URLError, OSError, ValueError, UnicodeDecodeError):
        # Unreadable: keep the stricter decision (only the summary rule) rather than fail the hook.
        return None


def deploy_workflows(value):
    # DEPLOY_WORKFLOWS: `;`-separated workflow names (the caller's `workflows:` entries that deploy).
    return {name.strip() for name in (value or '').split(';') if name.strip()}


def branch_tip(repo, branch, token):
    """The sha the branch points at now, or None when the branch name is not a plain ref (then never re-run)."""
    if not re.fullmatch(r'[\w./-]+', branch or '') or '..' in branch:
        return None
    ref = api(f'/repos/{repo}/git/ref/heads/{urllib.parse.quote(branch, safe="/")}', token)
    return (ref.get('object') or {}).get('sha')


def deploy_guard(run, tip):
    """Return None when re-running this deploy run is safe, else the reason to skip it."""
    sha = run.get('head_sha') or ''
    if not tip:
        return f'deploy: branch {run.get("head_branch")!r} unreadable, not re-run'
    if tip != sha:
        return f'deploy superseded: {run.get("head_branch")} is at {tip[:12]}, not {sha[:12]}; the newer push deploys'
    return None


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
        logs = {
            j['id']: api(f'/repos/{repo}/actions/jobs/{j["id"]}/logs', token, raw=True)
            for j in jobs if needs_log(j, annotations)
        }
        run = api(f'/repos/{repo}/actions/runs/{run_id}', token)
        current = int(run.get('run_attempt') or 0)
        action, reason, lost = decide(jobs, annotations, attempt, current, args.max_attempts, logs=logs)
        if action == 'skip' and lost and reason.startswith('failed for another reason'):
            # Only then is the `needs` graph worth a read: a job that needs a lost one may be its consequence.
            workflow = run_workflow(repo, run, token)
            if workflow:
                action, reason, lost = decide(jobs, annotations, attempt, current, args.max_attempts, workflow, logs)
        if action == 'rerun' and run.get('name') in deploy_workflows(os.environ.get('DEPLOY_WORKFLOWS')):
            # Read last, just before the POST: the window in which a newer push can land stays seconds long.
            skip = deploy_guard(run, branch_tip(repo, run.get('head_branch') or '', token))
            if skip:
                action, reason = 'skip', skip
            else:
                reason += '; deploy sha is still the branch tip'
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

# Demo video script (3-5 minutes)

1. **Problem (20s).** "Security tools are either expensive or noisy. Cerberus
   is a self-hosted scanner that comments on pull requests with findings that
   matter."
2. **Open a PR (40s).** In a demo repo, add `const key = "AKIA..."`, bump
   `lodash` to 4.17.15, and add
   `db.query("SELECT ... " + req.query.id)`. Push and open a PR.
3. **The PR (40s).** Show the check run failing, then the comment: the secret
   is masked, the lodash CVE says "Reachability: called", and the SQL
   injection is listed.
4. **Taint trace (40s).** Open the SAST finding in the dashboard. Show the
   data flow from `req.query.id` to `db.query` across two files.
5. **Fix it (40s).** Click "Open fix pull request" on the lodash finding and
   show the PR it opens. Explain a finding with the local model.
6. **Dashboard (30s).** The risk page with its fix-first list, policies, and
   the audit log.
7. **Architecture (40s).** The README diagram, then Grafana: one trace from
   webhook to notifier, and the scan-latency panel.
8. **Close (10s).** Repository link and "runs with one docker compose
   command".

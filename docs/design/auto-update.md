# Design note: automatic dependency-upgrade pull requests

*Status: design, to be built in Phase 9. This is roadmap step 287.*

Cerberus already computes the smallest safe version for each vulnerable
package (`sca.Match.FixVersion`). An "auto-fix" job would turn that into a
pull request.

1. **Trigger.** A default-branch scan finishes with fixable matches at or
   above the repository's `fail_on` threshold. Matches suppressed by VEX are
   skipped.
2. **Group.** Make one PR per ecosystem and lockfile. Open at most N PRs per
   repository, and never reopen one that the user closed. Remember the
   closed ones by `(lockfile, package, fix version)`.
3. **Edit.** This step must run in the sandbox (`internal/sandbox`) with the
   network allowed only to the package registry.
   - Go: `go get pkg@ver && go mod tidy`.
   - npm: `npm install pkg@ver --package-lock-only`. For a transitive
     package, add an `overrides` entry.
   - Poetry: `poetry update pkg`. Cargo: `cargo update -p pkg --precise ver`.
   - Maven: change the version in `<dependencies>` or the property.
4. **Verify.** Run the dependency scan on the result. Only open the PR if
   the targeted advisories are gone and no new ones appear.
5. **Open.** Use a branch named `cerberus/deps/<eco>-<pkg>-<ver>`. Create it
   through the GitHub App with Git Data API commits, not by pushing from the
   worker, so no git credentials sit on disk. The PR body lists the
   advisories, CVSS, EPSS and KEV data, and the changelog link.
6. **Safety.** Never run the project's install scripts: use `--ignore-scripts`
   and the equivalents. Treat registry content as hostile, and make every PR
   reviewable rather than auto-merging it.

# Preview: reachability

*This is roadmap step 293. The analysis itself is built in Phase 9.*

Most vulnerable dependencies are never exploitable in a given application,
because the application never calls the vulnerable code. Reachability
analysis builds a **call graph** from the application's entry points
(`main`, HTTP handlers and exported functions). It then checks whether any
path reaches one of the **vulnerable symbols** an advisory names. OSV
advisories for Go list these in `affected[].ecosystem_specific.imports[].symbols`,
which is how `govulncheck` works.

A reachable finding keeps its severity. An unreachable one can be ranked
lower, or turned into a VEX statement automatically with the justification
`vulnerable_code_not_in_execute_path`, with the call-graph evidence attached.
The pitfalls are reflection, dynamic dispatch, `init` side effects and code
that runs at build time. When the analysis is unsure, the safe default is
"reachable".

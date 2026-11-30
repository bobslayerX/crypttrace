# Contributing changes

For each completed code change, commit the work on a feature branch, push
the branch to GitHub, and open a pull request against `main`. Wait for all
PR checks to pass, then merge the tested revision and fast-forward the local
`main` branch. If a check fails, investigate and fix it before merging.

For user-facing changes, include the package version bump and changelog in
the feature PR when possible. After merging, publish a GitHub Release tagged
at the merged commit. Wait for the PyPI publishing workflow to finish and
verify that PyPI serves the wheel and source distribution for that version.

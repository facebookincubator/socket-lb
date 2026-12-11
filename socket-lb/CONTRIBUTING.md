# Contributing to socket-lb

We want to make contributing to socket-lb as easy and transparent as possible.

## Our Development Process

The source of truth for socket-lb is maintained at Meta and synchronized to
GitHub. External pull requests are imported into Meta's internal review system.
After a change is accepted and lands internally, ShipIt synchronizes the
resulting commit back to GitHub and closes the pull request. The synchronized
commit may therefore differ from the original pull request commit while
preserving its changes.

## Pull Requests

We actively welcome your pull requests.

1. Fork the repository and create your branch from `main`.
2. Add tests for code that should be tested.
3. Update the documentation when changing an API or user-facing behavior.
4. Run `./build_socket_lb.sh` and ensure the test suite passes.
5. For BPF changes, run the applicable privileged tests described in
   `VERIFICATION.md` and include the results in the pull request.
6. Complete the Contributor License Agreement ("CLA") if you have not already
   done so.

## Contributor License Agreement ("CLA")

To accept your pull request, we need you to submit a CLA. You only need to do
this once to work on any of Meta's open source projects.

Complete your CLA here: <https://code.facebook.com/cla>.

## Issues

We use GitHub issues to track public bugs. Please provide a clear description
and sufficient instructions to reproduce the problem.

Meta has a [bug bounty program](https://bugbounty.meta.com/) for the safe
disclosure of security bugs. For security issues, follow the process described
there instead of filing a public issue.

## Coding Style

* Follow the style of the surrounding C++ and CMake code.
* Use two spaces for indentation rather than tabs.
* Keep C++20 code compatible with both Clang and GCC.
* Include focused tests with behavior changes and bug fixes.

## License

By contributing to socket-lb, you agree that your contributions will be
licensed under the LICENSE file in the root directory of this source tree.

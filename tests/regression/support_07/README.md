# SUPPORT-07 regression

Run `npm ci --ignore-scripts` here, then `node test.mjs /path/to/role support_07`.
The test parses the actual workflow and evaluates its conditions with GitHub's expression library. It does not run Actions or provision cloud resources.

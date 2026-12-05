# R3.2b — Complete Python regression

Reference commit: 274ee898fbf1bc42dc5271ea84cd88dd4d41a91e. Reference tree: 7c40eb49e17f31c9277f8379e4d3118f70f8b20f.

Local Linux container, Python 3.13.5. Direct Git clone failed because github.com could not be resolved. Retrieved missing Python sources and tests via the GitHub connector, reproduced the synthetic output through the CLI, and checked every file in the complete qryptpath/*.py, tests/*.py and examples/*.json scope against the reference tree using git hash-object. Exact set: 14 package files, 13 test files and two example JSON files; 29/29 matches. This is a complete scoped Python regression, not a full Git checkout.

Command: PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v

Result: 107 tests passed; zero failures/errors; 0.492 s. Local log SHA-256: 5d8415fe0538addb3c7d08f77ea66377d760fd0abc0899a7bda83a87fbb5cd25. Local scoped blob manifest SHA-256: 0c0a73dcd27273293c94a24149e54046e3b67fb727ffe7c7e38ca6f521ae596b. CLI synthetic example output also matched the committed Git blob. Timing is an observation, not a performance benchmark.

No engine changes. No native Windows/AD CS or interoperability qualification, no production readiness, no integration into main. Next: R3.3 bounded alternative selection, retaining separate infeasible and search-limit states.

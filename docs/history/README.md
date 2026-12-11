# Commit history mapping

Claude co-author trailers were removed from existing commits. Human author and committer identities, timestamps, source code, and parent relationships were preserved. References in commit messages, documentation, and graph metadata now identify the corresponding rewritten commits.

[commit-map.tsv](commit-map.tsv) maps every original commit reachable from the published branches before cleanup to its rewritten historical equivalent. The maintenance commit adding this directory is separate from that historical mapping.

Saved experiment and preflight reports retain their original pipeline_commit values because those identify the code recorded at measurement time. Use the mapping to locate the corresponding rewritten commit. Original reports, source revision pins, checksums, and experiment payloads were not changed.

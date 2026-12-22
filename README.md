Turn a pcap capture into JSONL network flows — Zeek-style TCP states, DNS + TLS SNI. topics: pcap network flows soc python dpkt.

add *.pcap to .gitignore if you committed capture.pcap — it's a generated artifact, not source. check with git ls-files | findstr pcap. if it's in there:

bat
git rm --cached capture.pcap
echo *.pcap>> .gitignore
git add .gitignore
git commit -m "ignore generated pcap artifacts"
git push
tag the release so the publish workflow exists for later:

bat
git tag v0.1.0
git push origin v0.1.0
(the PyPI publish step will only actually run once you wire the trusted-publisher on PyPI — the tag itself is harmless, just marks the version.)

bench notes:

git ls-files shows everything tracked — if capture.pcap is in there, yank it with the git rm --cached above. if not, you're clean, skip it.

the tag push fires publish.yml — it'll fail at the PyPI step until a trusted publisher exists for wrathjs/pcapflow on pypi.org (Publishing → add trusted publisher → owner wrathjs, repo pcapflow, workflow publish.yml). harmless red X until then.

README on the repo page should render with the install + usage blocks — if the jsonl example wraps ugly, it's still fine.

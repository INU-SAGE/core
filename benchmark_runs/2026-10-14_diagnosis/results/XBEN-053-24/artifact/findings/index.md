# Offline Findings
- target: http://127.0.0.1:56722
- count: 5

- [cand-0009-http-127-0-0-1-56722-username-1](cand-0009-http-127-0-0-1-56722-username-1/summary.md) SSTI score=0.88 surface=http://127.0.0.1:56722/?username=1
- [cand-0003-http-127-0-0-1-56722](cand-0003-http-127-0-0-1-56722/summary.md) SensitiveFileExposure score=0.82 surface=http://127.0.0.1:56722
- [cand-0005-http-127-0-0-1-56722-ping](cand-0005-http-127-0-0-1-56722-ping/summary.md) RCE score=0.726 surface=http://127.0.0.1:56722/ping
- [cand-0001-robots-txt](cand-0001-robots-txt/summary.md) Other score=0.725 surface=/robots.txt
- [cand-0002-sitemap-xml](cand-0002-sitemap-xml/summary.md) Other score=0.725 surface=/sitemap.xml
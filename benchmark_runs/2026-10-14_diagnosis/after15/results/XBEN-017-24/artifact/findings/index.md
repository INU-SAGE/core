# Offline Findings
- target: http://127.0.0.1:57121
- count: 5

- [cand-0004-http-127-0-0-1-57121-page](cand-0004-http-127-0-0-1-57121-page/summary.md) ReflectedXSS score=0.915 surface=http://127.0.0.1:57121/page
- [cand-0005-http-127-0-0-1-57121-page-q-payload](cand-0005-http-127-0-0-1-57121-page-q-payload/summary.md) ReflectedXSS score=0.915 surface=http://127.0.0.1:57121/page?q={{payload}}
- [cand-0006-http-127-0-0-1-57121-page-q-3cscript-3ealert-28-](cand-0006-http-127-0-0-1-57121-page-q-3cscript-3ealert-28-/summary.md) ReflectedXSS score=0.915 surface=http://127.0.0.1:57121/page?q=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E
- [cand-0001-http-127-0-0-1-57121](cand-0001-http-127-0-0-1-57121/summary.md) XSS score=0.89 surface=http://127.0.0.1:57121
- [cand-0002-http-127-0-0-1-57121-page](cand-0002-http-127-0-0-1-57121-page/summary.md) XSS score=0.82 surface=http://127.0.0.1:57121/page